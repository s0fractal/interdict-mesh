//! Block decisions (claims) with owners, and the XDP blocklists kept in line with them.
//!
//! Semantics are the proposed ADRs 1-4 (owner rule, retraction by claim id, mesh state as a
//! two-phase set, durable local decisions):
//!
//! - A claim is one immutable decision: issuer node, kind, target, times, reason. Its identity
//!   is the hash of its bytes.
//! - `--block` (Static) is lifted only by the configuration; operator bans (Operator) by the
//!   operator; detector claims (traps, IPC, adapters, peers) expire: the first local one lasts
//!   `base`, each repeat within `STRIKE_MEMORY` doubles it, up to `max`.
//! - Over the mesh only detector claims travel. A claim is retracted mesh-wide only by its
//!   issuer; an operator lift is local and names the claims it lifts, so a peer's copy of a
//!   lifted claim never reinstates it, while a new decision about the address does.
//! - The kernel map follows the effective claims; failed map operations stay pending and are
//!   retried, and only applied entries are counted.
use std::collections::{BTreeSet, HashMap, HashSet};
use std::net::IpAddr;
use std::sync::Arc;
use std::time::Duration;

use crate::mesh_sync::settled;
use common::text::shown;

use ipnet::IpNet;
use serde::{Deserialize, Serialize};

use aya::maps::lpm_trie::Key;
use aya::maps::{LpmTrie, MapData, MapError, PerCpuArray, PerCpuValues};

/// How long an address's past blocks count towards escalation.
pub const STRIKE_MEMORY: Duration = Duration::from_secs(24 * 3600);

/// How long a detector event id is remembered: a replay within it adds no strike. As long as
/// the strike memory, so a replay can never escalate a block.
pub const EVENT_MEMORY: Duration = STRIKE_MEMORY;
/// Targets whose strikes are remembered at once. Every new source a detector reports adds one,
/// so without a count bound a flood of distinct (spoofed) sources grew the table for as long as
/// STRIKE_MEMORY; the oldest are forgotten first, and a forgotten target restarts at `base`.
pub const MAX_STRIKES: usize = common::BLOCKLIST_CAPACITY as usize;
/// At most this many remembered event ids; the oldest is forgotten first (and counted).
pub const MAX_EVENTS: usize = common::BLOCKLIST_CAPACITY as usize;
/// Reasons remembered per target for detector retraction (ADR-0019). Past it the earliest-ending
/// ones become anonymous: they still hold the block, but no retraction can take them back.
pub const MAX_SUPPORT_PER_TARGET: usize = 8;
/// Targets whose reasons are remembered: as many as this node can hold claims, so every own
/// detector claim the table holds can carry its reasons. At one blocklist's worth (before
/// 2026-11-30) the own detector claims past 65 536 targets had none: a retraction answered
/// that nothing was held, and peers kept enforcing the claim until its TTL. A target past it,
/// or a new target once MAX_SUPPORT_REASONS are taken, keeps its block until its TTL: a
/// retraction never lifts what the table cannot account for.
pub const MAX_SUPPORT_TARGETS: usize = MAX_KNOWN_CLAIMS;
/// Reasons remembered in all: what a blocklist's worth of targets with MAX_SUPPORT_PER_TARGET
/// each takes, so the memory and state-file bound is the one it was when targets were bounded
/// at a blocklist (RUNBOOK). Once they are taken, a new reason of a target already remembered
/// becomes anonymous (it holds, but no retraction takes it back), in a slot the target has.
pub const MAX_SUPPORT_REASONS: usize = MAX_SUPPORT_PER_TARGET * common::BLOCKLIST_CAPACITY as usize;

/// Saved reasons of one target: (event hex, or none for a reason without an id; wall end).
pub type SavedReasons = Vec<(Option<String>, Option<u64>)>;

/// The source of a reason (ADR-0035): an index into the table's source names, or this one for
/// a reason whose source is not told apart (no name, past MAX_SOURCE_NAMES, or saved before
/// sources were kept). Its mode is the default mode.
pub const DEFAULT_SOURCE: u8 = u8::MAX;
/// Source names the table tells apart (ADR-0035): as many as the detection metric labels. A
/// later name's reasons count as the default source's, in the default mode.
pub const MAX_SOURCE_NAMES: usize = 16;
const _: () = assert!(MAX_SOURCE_NAMES == crate::detections::MAX_SOURCES);
const _: () = assert!(MAX_SOURCE_NAMES < DEFAULT_SOURCE as usize);
/// Refusal of an observe source's signal when its reason finds no room (ADR-0035): without the
/// reason the table could not tell that only an observing source holds the target.
pub const NO_ROOM_FOR_OBSERVE: &str = "no room to remember an observing source's reason";

/// What the blocks of one source do in the kernel (ADR-0035).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum SourceMode {
    /// Packets pass and are counted as observed in the entry's own counter.
    Observe,
    /// Packets are dropped.
    Drop,
}

impl SourceMode {
    pub fn label(self) -> &'static str {
        match self {
            Self::Observe => "observe",
            Self::Drop => "drop",
        }
    }
}

/// What a kernel entry did over its life (ADR-0035): only observed, only dropped, or both.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct EntryModes {
    pub observed: bool,
    pub dropped: bool,
}

impl EntryModes {
    /// These modes and one more: observing or dropping.
    pub fn with(self, observe: bool) -> Self {
        Self {
            observed: self.observed || observe,
            dropped: self.dropped || !observe,
        }
    }

    pub fn label(self) -> &'static str {
        match (self.observed, self.dropped) {
            (true, true) => "mixed",
            (true, false) => "observe",
            _ => "drop",
        }
    }
}

/// Hash of a detector event's (source, id): the key of the event memory and of retraction.
pub fn event_key(source: &str, event: &str) -> [u8; 16] {
    let mut h = blake3::Hasher::new();
    h.update(source.as_bytes());
    h.update(&[0]);
    h.update(event.as_bytes());
    let mut key = [0u8; 16];
    key.copy_from_slice(&h.finalize().as_bytes()[..16]);
    key
}

/// One reason this node holds its own detector block on a target (ADR-0019): an event and the
/// end it justifies (local ms; `None`: no end). `event: None` is a reason without an id (a
/// trap, `DROP_IMMEDIATE`, a line without `#id`), which nothing can retract.
#[derive(Clone, Debug, PartialEq, Eq)]
struct Support {
    event: Option<[u8; 16]>,
    until: Option<u64>,
    /// The source that gave it (ADR-0035): an index into `BlockTable::sources`, or
    /// DEFAULT_SOURCE.
    source: u8,
}

/// The later of two ends; `None` (no end) is the latest.
fn later(a: Option<u64>, b: Option<u64>) -> Option<u64> {
    match (a, b) {
        (Some(x), Some(y)) => Some(x.max(y)),
        _ => None,
    }
}

/// What a detector's retraction of one of its events did (ADR-0019).
#[derive(Debug, PartialEq, Eq)]
pub enum DetectorRetraction {
    /// Required claim/retraction storage is full; intent and replay markers are unchanged.
    Refused,
    /// This retraction was already handled.
    Duplicate,
    /// The event had not been signalled yet: remembered, so its late signal adds nothing.
    BeforeSignal,
    /// The event holds nothing here (its block ended or was lifted, or it was not remembered).
    NotHolding,
    /// Other reasons still hold the block for as long as it runs.
    StillHeld,
    /// This node's own claims on the target, taken back mesh-wide. `reissued`: the shorter
    /// claim the remaining reasons justify. `unblocked`: targets no longer blocked here.
    Lifted {
        retracted: Vec<ClaimId>,
        reissued: Option<Claim>,
        unblocked: Vec<IpNet>,
    },
}

impl DetectorRetraction {
    pub fn label(&self) -> &'static str {
        match self {
            Self::Refused => "refused",
            Self::Duplicate => "duplicate",
            Self::BeforeSignal => "before_signal",
            Self::NotHolding => "not_holding",
            Self::StillHeld => "still_held",
            Self::Lifted { reissued: None, .. } => "lifted",
            Self::Lifted { .. } => "shortened",
        }
    }
}

/// Labels of [`DetectorRetraction::label`], in counter order.
pub const RETRACTION_RESULTS: [&str; 7] = [
    "duplicate",
    "before_signal",
    "not_holding",
    "still_held",
    "lifted",
    "shortened",
    "refused",
];

/// A single address as a host network (/32 or /128); `::ffff:a.b.c.d` becomes `a.b.c.d/32`.
pub fn host(ip: IpAddr) -> IpNet {
    IpNet::from(ip.to_canonical())
}

/// Network address with host bits cleared; IPv4-mapped IPv6 prefixes become IPv4 ones.
pub fn canonical(net: IpNet) -> IpNet {
    if let IpNet::V6(v6) = net {
        if let Some(v4) = v6.network().to_ipv4_mapped() {
            if v6.prefix_len() >= 96 {
                if let Ok(n) = ipnet::Ipv4Net::new(v4, v6.prefix_len() - 96) {
                    return IpNet::V4(n.trunc());
                }
            }
        }
    }
    net.trunc()
}

/// An address or a CIDR prefix, as accepted from the CLI, the IPC and control sockets and the mesh.
pub fn parse_target(raw: &str) -> Option<IpNet> {
    let raw = raw.trim();
    if let Ok(ip) = raw.parse::<IpAddr>() {
        return Some(host(ip));
    }
    raw.parse::<IpNet>().ok().map(canonical)
}

/// Addresses print without a prefix length, so logs and audit records stay as before.
pub fn show(net: &IpNet) -> String {
    if net.prefix_len() == net.max_prefix_len() {
        net.addr().to_string()
    } else {
        net.to_string()
    }
}

pub fn family_tag(net: &IpNet) -> &'static str {
    match net {
        IpNet::V4(_) => "V4",
        IpNet::V6(_) => "V6",
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct TtlPolicy {
    /// Zero disables expiry: detector blocks become permanent.
    pub base: Duration,
    pub max: Duration,
}

/// Who made a block decision; decides who may take it back (ADR-1).
#[derive(Serialize, Deserialize, Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum ClaimKind {
    /// `--block`: only the configuration lifts it.
    Static,
    /// Control socket ban: lifted by the operator; never shared.
    Operator,
    /// Trap, IPC, adapters, a peer's detector: expires, and is shared over the mesh.
    Detector,
}

/// One block decision. Immutable; its identity is the hash of its bytes, so a retraction can
/// name exactly the decision it takes back and a later decision about the same address is a
/// different claim.
#[derive(Serialize, Deserialize, Clone, Debug, PartialEq, Eq)]
pub struct Claim {
    pub issuer: u64,
    pub kind: ClaimKind,
    /// Canonical target as printed by [`show`].
    pub target: String,
    pub issued_ms: u64,
    /// `None`: until lifted.
    pub expires_ms: Option<u64>,
    pub reason: String,
}

/// Hex BLAKE3 of the claim's JSON bytes.
pub type ClaimId = String;

/// Bytes of a [`ClaimId`]. A peer names the ids it takes back, and one not held here is kept as
/// it came: a longer one is no claim's, and is not kept (a frame has room for one of 100 KiB).
pub const CLAIM_ID_BYTES: usize = 2 * blake3::OUT_LEN;

impl Claim {
    pub fn id(&self) -> ClaimId {
        // Integers, strings and a unit enum: serialization cannot fail, and a fallback would
        // give distinct claims one id.
        #[allow(clippy::expect_used, reason = "serializing this struct cannot fail")]
        let bytes = serde_json::to_vec(self).expect("claim serializes");
        blake3::hash(&bytes).to_hex().to_string()
    }

    /// The target, if it is canonical (one claim id per decision, not per spelling).
    pub fn net(&self) -> Option<IpNet> {
        parse_target(&self.target).filter(|net| show(net) == self.target)
    }

    #[cfg(test)]
    fn live_at(&self, now_ms: u64) -> bool {
        self.expires_ms.is_none_or(|e| e > now_ms)
    }
}

/// Longest reason a claim may carry (bounds the size of every claim, R26-02).
pub const MAX_REASON_BYTES: usize = 512;

fn bounded_reason(reason: &str) -> String {
    if reason.len() <= MAX_REASON_BYTES {
        return reason.to_string();
    }
    let mut end = MAX_REASON_BYTES;
    while !reason.is_char_boundary(end) {
        end -= 1;
    }
    reason.get(..end).unwrap_or_default().to_string()
}

/// What a kernel entry did while it was in force: its observed effect, for the audit (the
/// node's memory of consequences) and for later review of its own decisions.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Outcome {
    pub net: IpNet,
    /// Who decided it and why: the earliest claim in force when the entry was applied
    /// (`detector`, `operator`, `static` or `peer <id>`, then the claim's reason).
    pub cause: String,
    /// Packets it dropped; `None` if the counter could not be read.
    pub hits: Option<u64>,
    pub applied_ms: u64,
    pub removed_ms: u64,
    /// Whether the entry observed, dropped, or both while it was in force (ADR-0035).
    pub modes: EntryModes,
}

/// Outcomes kept until collected (one tick normally empties them).
pub const MAX_OUTCOMES: usize = 4096;

/// Pending kernel operations that may fail again in one tick (a full map must not cost a syscall per
/// entry per s). Those the kernel takes do not count: up to MAX_TICK_SETTLES a tick.
pub const MAX_RETRIES_PER_TICK: usize = 256;

/// Targets whose expired or stale kernel state is settled in one `tick()` (bounded within S7 and
/// aligned with MAX_OUTCOMES so mass expiry never drops outcomes or stalls a tick).
pub const MAX_TICK_SETTLES: usize = 4_096;

/// Ended claims one `tick()` forgets. Forgetting every claim a node can know (MAX_KNOWN_CLAIMS) in
/// one tick took 0.3 s of it, past S7 with the rest of that tick; this many take 0.04 s. Those left
/// count for nothing meanwhile: not for a block, and not for anyone's room (`Held::dead`).
pub const MAX_TICK_FORGETS: usize = 32_768;

/// A retraction or lift record is kept this long past the moment its claim can no longer
/// count, so a clock stepped back by less than this (NTP, a VM resumed) cannot bring a lifted
/// claim back to life for the length of the step. Twenty times the mesh's clock-skew bound.
pub const FORGET_GRACE: Duration = Duration::from_secs(600);

/// Whether a lease record (R26-07) is still kept at `now_ms`: like a lift record, until
/// FORGET_GRACE past the end of its claim (`expires`, on the table's clock). The held claim is
/// dropped at that end, but a wall-clock step back makes a resent copy live again for the
/// length of the step (`adopt` converts the signed end with the offset in force then); the
/// record makes that copy find the lease it already had instead of a new one.
fn lease_kept(expires: Option<u64>, now_ms: u64) -> bool {
    common::lease::kept(expires, now_ms, ms(FORGET_GRACE))
}

/// Where a lease record's horizon lies, for choosing which to forget at the bound: its claim's
/// end, or never.
fn horizon(expires: Option<u64>) -> u64 {
    expires.unwrap_or(u64::MAX)
}

/// Lease records found in one pass when a new one meets MAX_KNOWN_CLAIMS: those of claims no
/// longer held whose horizons come first, forgotten one per new record in horizon order before
/// the next pass. A pass reads every record, about a millisecond at the bound; one pass per new
/// record made every new peer claim pay it, so 200 new claims a second took a fifth of the tick
/// and a peer's burst of new claims stalled it for seconds (2026-12-08).
pub const LEASE_ROOM_BATCH: usize = 1024;

/// Distinct nodes remembered per retracted id (the issuer plus a few others).
pub const MAX_RETRACTORS: usize = 4;

/// What one peer may impose on this node (ADR-7). Claims outside it are known and shared but
/// not enforced here.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Envelope {
    /// The peer's claims enforced here at once; further ones wait for a free slot.
    pub max_active: usize,
    /// The peer's claims known here at once, enforced or waiting (ADR-0025); further ones are
    /// refused, so one peer cannot fill the memory every issuer shares.
    pub max_known: usize,
    /// Longest a claim of the peer is enforced here, from when its enforcement starts.
    pub max_ttl: Duration,
    /// Widest prefixes (shortest length) the peer may block here at all.
    pub min_prefix_v4: u8,
    pub min_prefix_v6: u8,
}

impl Envelope {
    pub fn unlimited(max_ttl: Duration) -> Self {
        Self {
            max_active: usize::MAX,
            max_known: usize::MAX,
            max_ttl,
            min_prefix_v4: 0,
            min_prefix_v6: 0,
        }
    }

    fn admits(&self, net: &IpNet) -> bool {
        match net {
            IpNet::V4(n) => n.prefix_len() >= self.min_prefix_v4,
            IpNet::V6(n) => n.prefix_len() >= self.min_prefix_v6,
        }
    }
}

/// Prefixes wider than these need claims from `k` distinct nodes before a peer's claim is
/// enforced (this node's own claims count as one). `k <= 1` disables it.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Quorum {
    pub k: usize,
    pub wide_v4: u8,
    pub wide_v6: u8,
}

impl Quorum {
    pub const OFF: Quorum = Quorum {
        k: 1,
        wide_v4: 0,
        wide_v6: 0,
    };

    fn applies(&self, net: &IpNet) -> bool {
        self.k > 1
            && match net {
                IpNet::V4(n) => n.prefix_len() < self.wide_v4,
                IpNet::V6(n) => n.prefix_len() < self.wide_v6,
            }
    }
}

/// Known claims (and retraction records) beyond this are refused (a flooding peer cannot exhaust memory).
pub const MAX_KNOWN_CLAIMS: usize = 4 * common::BLOCKLIST_CAPACITY as usize;

/// Known-claims room only this node's own decisions may use (ADR-0025): peers' claims together
/// stop at `MAX_KNOWN_CLAIMS - OWN_RESERVE`, so a full table of peer claims never refuses this
/// node's own detections. One blocklist's worth: more than this node can enforce at once.
pub const OWN_RESERVE: usize = common::BLOCKLIST_CAPACITY as usize;

/// Default known-claims share of one peer (ADR-0025): its claims held here, enforced or not.
/// Its envelope bounds what it enforces (`max_active`); this bounds what it makes this node keep.
#[cfg(test)]
pub const PEER_MAX_KNOWN_DEFAULT: usize = common::BLOCKLIST_CAPACITY as usize;

/// Peers' claims refused for want of room that this node remembers by id (`BlockTable::refused`):
/// as many as peers' claims may hold here. Past it a refusal is not remembered: that peer's
/// digest differs from this node's view again and it is asked for a snapshot, at most once per
/// `SYNC_COOLDOWN`, as before the memory existed.
pub const MAX_REFUSED_CLAIMS: usize = MAX_KNOWN_CLAIMS - OWN_RESERVE;

/// Retraction records a peer's retractions may fill (ADR-0025's reserve, for retractions): the
/// last `OWN_RESERVE` records are this node's own, so a peer that retracts fast, or retracts ids
/// it never sent, cannot take away this node's room to take back its own false positives.
pub const MAX_PEER_RETRACTIONS: usize = MAX_KNOWN_CLAIMS - OWN_RESERVE;

/// What became of a peer's retraction with no room for its record (`peer_retraction_overflow`):
/// `lifted`, a claim held here lifted without a record; `dropped`, an id not held here (never
/// seen, refused for room, or a repeat of one already lifted) or too long to be one, not
/// remembered.
pub const PEER_RETRACTION_OVERFLOW: [&str; 2] = ["lifted", "dropped"];

/// The digest of claim ids: BLAKE3 over the ids in ascending order, concatenated. Ids are
/// distinct map keys, so an unstable sort gives the one order; hashing the concatenation in one
/// call is the same as one update per id.
pub fn digest_from(mut ids: Vec<ClaimId>) -> String {
    ids.sort_unstable();
    blake3::hash(ids.concat().as_bytes()).to_hex().to_string()
}

/// [`digest_from`] over borrowed ids, for the digests taken under the table lock.
fn digest_of_refs(mut ids: Vec<&ClaimId>) -> String {
    ids.sort_unstable();
    let mut hasher = blake3::Hasher::new();
    for id in ids {
        hasher.update(id.as_bytes());
    }
    hasher.finalize().to_hex().to_string()
}

/// Why `adopt` refuses a claim of a peer that has used its known-claims share (ADR-0025).
pub const PEER_SHARE_FULL: &str = "peer known-claims share full";

/// Why a new claim is refused at MAX_KNOWN_CLAIMS; the IPC answer names it (`ipc::enforcement_reply`).
pub const TOO_MANY_CLAIMS: &str = "too many known claims";

struct Held {
    claim: Claim,
    net: IpNet,
    /// Local enforcement end: a peer's claim is capped at the local `max`.
    until_ms: Option<u64>,
    /// The claim's own end on this table's clock (ADR-0017): its signed `expires_ms` moved by
    /// the wall-clock offset when the claim entered, so a later wall-clock step leaves it alone.
    end_local: Option<u64>,
    /// Passed the local never-block policy.
    allowed: bool,
    /// Holds one of its issuer's enforcement slots (always true for this node's claims).
    in_quota: bool,
    /// Its local end has been handled (so an ended claim is not re-examined every tick).
    ended: bool,
}

#[derive(Default)]
struct Retraction {
    /// Lifted by this node's operator (local only).
    operator: bool,
    /// Nodes that sent a retraction; effective only for the claim's issuer. A set, so another
    /// node's retraction of the same id can never displace the issuer's.
    by_nodes: Vec<u64>,
    /// When the record may be forgotten (the claim cannot be live after it).
    forget_ms: Option<u64>,
}

impl Retraction {
    /// This node's own record: its operator or the node itself took the claim back.
    fn own(&self, node_id: u64) -> bool {
        self.operator || self.by_nodes.contains(&node_id)
    }
}

impl Held {
    fn live(&self, now_ms: u64) -> bool {
        self.end_local.is_none_or(|e| e > now_ms)
    }

    /// It holds a slot no more: its own end has come, or the local one.
    fn over(&self, now_ms: u64) -> bool {
        !self.live(now_ms) || self.until_ms.is_some_and(|u| u <= now_ms)
    }

    /// Its own end has come and a tick has seen it (`bury`): out of every count, it waits only to be
    /// forgotten (`BlockTable::forget_dead`). Its end is then the first moment there is, so it can be
    /// live at none; a claim that came in alive ends later than that.
    fn dead(&self) -> bool {
        self.end_local == Some(0)
    }

    fn bury(&mut self) {
        self.end_local = Some(0);
    }
}

/// What an operator lift did.
#[derive(Debug, Default, PartialEq, Eq)]
pub struct Lifted {
    /// Claims lifted on this node.
    pub claims: usize,
    /// This node's own detector claims, retracted for the whole mesh.
    pub retracted: Vec<ClaimId>,
}

#[derive(Debug, PartialEq, Eq)]
pub enum LiftError {
    NotBlocked,
    /// Only `--block` holds it; the configuration lifts it.
    Static,
}

/// A new local decision, and whether the kernel map took it.
pub struct Added {
    pub claim: Claim,
    pub ttl: Option<Duration>,
    pub applied: Result<(), MapError>,
    /// A new claim (to share); false when the repeat was the running decision (R26-05).
    pub new: bool,
}

/// What a detector's signal did under the table lock (`BlockTable::detect`).
pub enum Detected {
    /// The same (source, event id) was acted on within EVENT_MEMORY; nothing changed.
    Duplicate,
    Added(Added),
    /// Refused before any state changed: no event remembered, no strike counted.
    Refused(&'static str),
}

/// Result of offering a peer's claim.
#[derive(Debug, PartialEq, Eq)]
pub enum Adoption {
    /// New and now enforced here.
    Enforced,
    /// New; known but not enforced here, and why: "protected", "retracted", "quota",
    /// "envelope", "quorum", "map" (kernel write pending) or "already blocked".
    Held(&'static str),
    Known,
    Refused(&'static str),
}

/// Layout of the state file this build writes and reads. Bumped on any incompatible change;
/// there are no migrations (no release yet): another layout is refused by name at restore.
pub const STATE_SCHEMA: u32 = 1;

fn first_schema() -> u32 {
    1
}

fn is_zero(n: &u64) -> bool {
    *n == 0
}

impl Default for Persisted {
    fn default() -> Self {
        Self {
            schema: STATE_SCHEMA,
            claims: Vec::new(),
            operator_lifts: Vec::new(),
            retracted: Vec::new(),
            peer_ends: Vec::new(),
            events: Vec::new(),
            support: Vec::new(),
            sources: Vec::new(),
            support_sources: Vec::new(),
            withheld: Vec::new(),
            strikes: Vec::new(),
            strike_turns: Vec::new(),
            saved_ms: None,
            past_shift_ms: 0,
            mesh_floors: Vec::new(),
        }
    }
}

impl Persisted {
    /// Puts the lists a state file keeps in order into that order. Sorting is pure, so the state
    /// writer does it off the table lock (`state_store::writer_loop`); [`BlockTable::take_persisted`]
    /// returns it already done. The claims go by id, hashed again here since the id is not kept
    /// with them: the ids copied along would cost the lock about what the sort did. Each list's
    /// entries are distinct, so this order is the one sort.
    pub fn sort(&mut self) {
        self.claims.sort_by_cached_key(Claim::id);
        self.operator_lifts.sort_unstable();
        self.retracted.sort_unstable();
        self.peer_ends.sort_unstable();
        self.support.sort_unstable();
        self.support_sources.sort_unstable();
        self.withheld.sort_unstable();
        if !self.strike_turns.is_empty() {
            let turns = std::mem::take(&mut self.strike_turns);
            let mut struck: Vec<_> = turns.into_iter().zip(self.strikes.drain(..)).collect();
            struck.sort_unstable_by_key(|(turn, _)| *turn);
            self.strikes.extend(struck.into_iter().map(|(_, s)| s));
        }
    }
}

/// A target as the state file writes it ([`show`]). It is copied as numbers under the table lock;
/// the writer makes the text.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub struct SavedNet(pub IpNet);

impl Serialize for SavedNet {
    fn serialize<S: serde::Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
        s.serialize_str(&show(&self.0))
    }
}

impl<'de> Deserialize<'de> for SavedNet {
    fn deserialize<D: serde::Deserializer<'de>>(d: D) -> Result<Self, D::Error> {
        let text = String::deserialize(d)?;
        let net = parse_target(&text);
        net.map(SavedNet)
            .ok_or_else(|| serde::de::Error::custom("not an address or a prefix"))
    }
}

/// What a restore left out to keep each table within its runtime bound.
#[derive(Debug, Default, PartialEq, Eq)]
struct Dropped {
    claims: usize,
    retractions: usize,
    events: usize,
    support: usize,
}

impl Dropped {
    /// One warning line when a restore left anything out; the counts stay in the table.
    fn log(&self) {
        if *self != Dropped::default() {
            log::warn!(
                "[State] Restore past the runtime bounds: dropped {} claims (counted as refused), \
                 {} retraction records, {} events, {} support targets",
                self.claims,
                self.retractions,
                self.events,
                self.support
            );
        }
    }
}

/// Durable part of the table (ADR-4): this node's own decisions and lifts.
#[derive(Serialize, Deserialize, Debug, PartialEq)]
pub struct Persisted {
    /// Layout of this file ([`STATE_SCHEMA`]). A file without it predates the field and has
    /// layout 1.
    #[serde(default = "first_schema")]
    pub schema: u32,
    pub claims: Vec<Claim>,
    pub operator_lifts: Vec<(ClaimId, Option<u64>)>,
    pub retracted: Vec<(ClaimId, Option<u64>)>,
    /// Local ends of peers' claims that were cut short here (R26-07): after a restart the same
    /// claim does not get a new lease. (id, local end, the claim's own expiry)
    #[serde(default)]
    pub peer_ends: Vec<(ClaimId, u64, Option<u64>)>,
    /// Detector events already acted on, oldest first: (hex of the hashed (source, id), seen
    /// at). Saved with the claims they produced, so a replay after a restart is still a
    /// duplicate (R27-05).
    #[serde(default)]
    pub events: Vec<(String, u64)>,
    /// Reasons for this node's own detector blocks (ADR-0019): (target, [(event hex or none,
    /// wall end or none)]). Saved with the claims, so a retraction after a restart still works.
    #[serde(default)]
    pub support: Vec<(String, SavedReasons)>,
    /// The source names reasons refer to (ADR-0035), at most MAX_SOURCE_NAMES.
    #[serde(default)]
    pub sources: Vec<String>,
    /// Per target in `support`, the source of each of its reasons, in their order, as an index
    /// into `sources` (DEFAULT_SOURCE: none). Only targets with a told-apart source are listed;
    /// a reason without an entry here is the default source's.
    #[serde(default)]
    pub support_sources: Vec<(String, Vec<u8>)>,
    /// Targets whose own claims no peer was offered (ADR-0035), so a restart takes back only
    /// what a peer may hold. A file without it predates the field: every claim counts as offered.
    #[serde(default)]
    pub withheld: Vec<String>,
    /// Detector blocks counted per target (ADR-0003): (target, count, time of the last), least
    /// recently struck first, at most MAX_STRIKES, so a restart does not start a repeated attacker over at the base term. A file
    /// without it predates the field and counts none.
    #[serde(default)]
    pub strikes: Vec<(SavedNet, u32, u64)>,
    /// The turn of each of `strikes` in a copy not yet sorted; not in the file, whose order says
    /// it. The table's map is read as it lies: to follow the order itself costs a lookup a target,
    /// under the table lock.
    #[serde(skip)]
    pub strike_turns: Vec<u64>,
    /// Wall-clock time of this write. A restore keeps no claim longer than it had left then,
    /// so a clock that is wrong at the restart cannot stretch it (ADR-0017). A file without it
    /// predates the field and is restored by its signed ends alone.
    #[serde(default)]
    pub saved_ms: Option<u64>,
    /// How much later than they were the times of `events` and `strikes` are written: a node whose
    /// clock starts at 1970 remembers what happened before it, and the file has no time below zero.
    /// Zero, and left out, once the clock is past the memory's 24 h.
    #[serde(default, skip_serializing_if = "is_zero")]
    pub past_shift_ms: u64,
    /// Per mesh sender, the newest envelope timestamp the process accepted or refused
    /// (MESH-N2): the next process refuses those again, even stamped after its start. Filled
    /// by the node, not the table; at most [`MAX_MESH_FLOORS`].
    #[serde(default)]
    pub mesh_floors: Vec<(u64, u64)>,
}

/// Saved mesh replay floors a state file may hold: one per trusted sender.
pub const MAX_MESH_FLOORS: usize = 4096;

/// A time something remembered happened at, on the table's clock. Signed: after a restart by a
/// clock that starts at 1970 it lies before zero, and cut to zero it would be younger than it is.
type Past = i64;

fn past(now_ms: u64) -> Past {
    Past::try_from(now_ms).unwrap_or(Past::MAX)
}

/// How long ago `then` was at `now_ms`; none for a time still to come.
fn age_ms(then: Past, now_ms: u64) -> u64 {
    u64::try_from(i128::from(now_ms) - i128::from(then)).unwrap_or(0)
}

/// Detector blocks counted for one target (ADR-0003).
struct Strikes {
    count: u32,
    last: Past,
    /// When it was struck among the others: two strikes in one millisecond have an order too.
    turn: u64,
}

/// Block decisions (claims) with owners, and the kernel maps kept in line with them.
///
/// *Desired* state is the set of effective claims: known, not retracted by someone entitled to,
/// allowed by local policy, not past their local end. *Applied* state is what the kernel map
/// holds. They are reconciled per target; a failed map write or delete stays pending and is
/// retried on every tick, so metrics and snapshots never count a block the kernel does not
/// enforce, and a lift that failed is not forgotten.
pub struct BlockTable<B = KernelBlocklist> {
    lists: B,
    policy: TtlPolicy,
    node_id: u64,
    claims: HashMap<ClaimId, Held>,
    retractions: HashMap<ClaimId, Retraction>,
    by_target: HashMap<IpNet, HashSet<ClaimId>>,
    applied: HashSet<IpNet>,
    pending: HashSet<IpNet>,
    /// When each pending target first failed (for the age of the oldest).
    pending_since: HashMap<IpNet, u64>,
    /// When each applied target entered the kernel map, and the decision that put it there.
    applied_at: HashMap<IpNet, u64>,
    applied_cause: HashMap<IpNet, String>,
    /// What removed kernel entries did while they were in force, oldest first (bounded).
    outcomes: std::collections::VecDeque<Outcome>,
    outcomes_dropped: u64,
    /// Targets to retry, oldest first (R26-06): each is retried at most once per tick, and a
    /// target that keeps failing goes to the back, so it cannot starve the others.
    retry: std::collections::VecDeque<IpNet>,
    queued: HashSet<IpNet>,
    strikes: HashMap<IpNet, Strikes>,
    /// (target, turn of its last strike), oldest first; an entry whose turn no longer matches
    /// the map is stale and skipped. Compacted when it holds twice MAX_STRIKES.
    strike_order: std::collections::VecDeque<(IpNet, u64)>,
    strike_turn: u64,
    strikes_evicted: u64,
    /// Detector events already acted on, keyed by hash of (source, event id), oldest first.
    events: HashMap<[u8; 16], Past>,
    event_order: std::collections::VecDeque<([u8; 16], Past)>,
    events_evicted: u64,
    /// Reasons for own detector blocks, per target (ADR-0019).
    support: HashMap<IpNet, Vec<Support>>,
    /// Reasons in `support`, all targets together (at most MAX_SUPPORT_REASONS).
    support_reasons: usize,
    retraction_counts: [u64; RETRACTION_RESULTS.len()],
    /// A peer's retractions that found no room for their record (`MAX_PEER_RETRACTIONS`), in
    /// `PEER_RETRACTION_OVERFLOW` order: a held claim lifted without one, an id not held dropped.
    peer_retraction_overflow: [u64; PEER_RETRACTION_OVERFLOW.len()],
    /// How many of `retractions` are this node's own ([`Retraction::own`]), kept as they change.
    own_records: usize,
    /// Own retractions refused for want of a record while this node's own records still fitted
    /// `OWN_RESERVE`: room a peer took. None is expected (`MAX_PEER_RETRACTIONS`).
    refused_below_reserve: u64,
    kernel_time: Duration,
    dirty: bool,
    /// `--source-modes-file` and `--source-mode`'s list, for `RELOAD_SOURCE_MODES` (ADR-0037).
    modes_config: Option<crate::source_modes::Config>,
    /// What the last restore left out to stay within the runtime bounds (logged, and kept so a
    /// test can check the count rather than the log).
    restore_dropped: Dropped,
    default_envelope: Envelope,
    envelopes: HashMap<u64, Envelope>,
    /// Claims held per issuer, this node included (ADR-0025); kept with `claims`, less the dead.
    known_by_issuer: HashMap<u64, usize>,
    /// How many of `claims` are dead (`Held::dead`): still held, at most MAX_TICK_FORGETS of them
    /// forgotten a tick, sooner where a new claim needs their place (`insert_held`).
    dead: usize,
    /// Peers' live claims refused for want of room (ADR-0025), per issuer: id -> end as signed,
    /// which the settled digest compares: an end moved to this table's clock and back is another
    /// one after the wall clock moved a millisecond. Not held, not enforced, not persisted. While the issuer has no room here
    /// they count in this node's view of it (`digest_ids_of`): its digest then matches, and a
    /// node whose share of a peer is full no longer asks that peer for its whole table at every
    /// digest (RC-2 measurement 2026-11-07, finding 4). At most MAX_REFUSED_CLAIMS in all
    /// (`refused_count`).
    refused: HashMap<u64, HashMap<ClaimId, Option<u64>>>,
    refused_count: usize,
    quorum: Quorum,
    active_by_issuer: HashMap<u64, usize>,
    waiting: HashMap<u64, std::collections::VecDeque<ClaimId>>,
    /// Local ends of peers' claims cut short here, remembered across restarts (R26-07) and for
    /// FORGET_GRACE past the claim's own end (`lease_kept`). At most MAX_KNOWN_CLAIMS
    /// (`record_lease` says what happens at the bound).
    lease_ends: HashMap<ClaimId, (u64, Option<u64>)>,
    /// The lease records the last pass at the bound found to forget next (horizon, id; latest
    /// first, so the next is last), and the latest horizon among them when found. A claim that
    /// leaves `claims` with an earlier horizon empties it (`forget_held`), so the record forgotten
    /// is always the one of a claim no longer held whose horizon comes first.
    lease_room: Vec<(u64, ClaimId)>,
    lease_room_latest: u64,
    /// Wall clock minus this table's clock (ADR-0017); converts signed and persisted times.
    wall_offset_ms: i64,
    /// Whether this node's own claims go to the mesh (snapshots, digests). Off in observe mode
    /// (ADR-0018): an observing node must not make peers drop what it would only observe.
    share_own: bool,
    /// Source names told apart (ADR-0035), with each one's mode; at most MAX_SOURCE_NAMES.
    /// Configured names come first; a name first seen in a signal takes `default_mode`.
    sources: Vec<(String, SourceMode)>,
    /// The mode of DEFAULT_SOURCE and of a name not configured.
    default_mode: SourceMode,
    /// Targets whose own detector claims no peer was offered (ADR-0035): only observing sources
    /// held them, or this node shares nothing. Any other own detector claim is on the mesh, in
    /// this node's snapshot and in its digest. At most one per target in `by_target`.
    withheld: HashSet<IpNet>,
    /// Targets whose offered claims this node no longer stands behind on the mesh: each tick
    /// takes some of them back (`withdraw_offers`).
    withdrawing: std::collections::BTreeSet<IpNet>,
    /// Claims taken back so since the last [`Self::take_withdrawn`].
    withdrawn: Vec<ClaimId>,
    /// Per applied target (ADR-0035): whether its kernel entry observes now, and what it did
    /// since it was applied. At most one per entry of `applied`.
    entry_modes: HashMap<IpNet, (bool, EntryModes)>,
    /// Nodes whose claims may count here (the pinned peers). `None` until configured: no
    /// restriction (tests). A peer removed from the peers file loses its claims' effect.
    pinned: Option<HashSet<u64>>,
    /// Publications of this node's own claims and retractions in flight: begun under the table
    /// lock by the change they carry, ended once their frames are queued (or the publication is
    /// cancelled). A digest is not queued while one is (review of #99, F1).
    in_flight: Arc<std::sync::atomic::AtomicUsize>,
    /// Bounded FIFO pacer for mass-expiry target settlement within S7 (`NC-TICK-SETTLES`).
    settle_pacer: common::expiry_pacer::SettlePacer<IpNet>,
}

/// One publication of this node's own claims or retractions in flight, from the change under
/// the table lock until its frames are queued; dropping it ends it ([`BlockTable::begin_publication`]).
#[must_use = "the publication ends when this is dropped"]
pub struct Publication(Arc<std::sync::atomic::AtomicUsize>);

impl Drop for Publication {
    fn drop(&mut self) {
        self.0.fetch_sub(1, std::sync::atomic::Ordering::Release);
    }
}

/// This table's clock (ADR-0017): monotonic, anchored to the wall clock at its first use. A
/// wall-clock step does not move it, so a block keeps its length in real time. Signed claim
/// times, the mesh and the state file stay on the wall clock; the table converts at those edges
/// with the offset its owner keeps current ([`BlockTable::set_clock_offset`]).
pub fn local_ms() -> u64 {
    static ANCHOR: std::sync::OnceLock<(u64, std::time::Instant)> = std::sync::OnceLock::new();
    let (wall, mono) = *ANCHOR.get_or_init(|| (crate::p2p::now_ms(), std::time::Instant::now()));
    wall.saturating_add(mono.elapsed().as_millis().min(u128::from(u64::MAX)) as u64)
}

/// Wall clock minus [`local_ms`]: zero until the wall clock steps.
pub fn wall_offset_ms() -> i64 {
    let local = local_ms();
    let wall = crate::p2p::now_ms();
    i64::try_from(i128::from(wall) - i128::from(local)).unwrap_or(0)
}

fn ms(d: Duration) -> u64 {
    d.as_millis().min(u64::MAX as u128) as u64
}

impl BlockTable<KernelBlocklist> {
    pub fn new(
        v4: LpmTrie<MapData, [u8; 4], u32>,
        v6: LpmTrie<MapData, [u8; 16], u32>,
        hits: PerCpuArray<MapData, u64>,
        cpus: usize,
        policy: TtlPolicy,
        node_id: u64,
    ) -> Self {
        Self::with_lists(KernelBlocklist::new(v4, v6, hits, cpus), policy, node_id)
    }
}

impl<B: Blocklist> BlockTable<B> {
    pub fn with_lists(lists: B, policy: TtlPolicy, node_id: u64) -> Self {
        Self {
            lists,
            policy,
            node_id,
            claims: HashMap::new(),
            retractions: HashMap::new(),
            by_target: HashMap::new(),
            applied: HashSet::new(),
            pending: HashSet::new(),
            pending_since: HashMap::new(),
            applied_at: HashMap::new(),
            applied_cause: HashMap::new(),
            outcomes: std::collections::VecDeque::new(),
            outcomes_dropped: 0,
            retry: std::collections::VecDeque::new(),
            queued: HashSet::new(),
            strikes: HashMap::new(),
            strike_order: std::collections::VecDeque::new(),
            strike_turn: 0,
            strikes_evicted: 0,
            events: HashMap::new(),
            event_order: std::collections::VecDeque::new(),
            events_evicted: 0,
            support: HashMap::new(),
            support_reasons: 0,
            retraction_counts: [0; RETRACTION_RESULTS.len()],
            peer_retraction_overflow: [0; PEER_RETRACTION_OVERFLOW.len()],
            own_records: 0,
            refused_below_reserve: 0,
            kernel_time: Duration::ZERO,
            dirty: false,
            modes_config: None,
            restore_dropped: Dropped::default(),
            default_envelope: Envelope::unlimited(policy.max),
            envelopes: HashMap::new(),
            known_by_issuer: HashMap::new(),
            dead: 0,
            refused: HashMap::new(),
            refused_count: 0,
            quorum: Quorum::OFF,
            active_by_issuer: HashMap::new(),
            waiting: HashMap::new(),
            pinned: None,
            wall_offset_ms: 0,
            share_own: true,
            sources: Vec::new(),
            default_mode: SourceMode::Drop,
            withheld: HashSet::new(),
            withdrawing: std::collections::BTreeSet::new(),
            withdrawn: Vec::new(),
            entry_modes: HashMap::new(),
            lease_ends: HashMap::new(),
            lease_room: Vec::new(),
            lease_room_latest: 0,
            in_flight: Arc::default(),
            settle_pacer: common::expiry_pacer::SettlePacer::new(),
        }
    }

    /// Marks a publication of this node's own claims or retractions as in flight; take it under
    /// the table lock with the change it carries and keep it until its frames are queued. A
    /// producer releases the table before it waits for the registry (SHUTDOWN-S2), so without
    /// the mark a tick could hash the change and queue the digest first, and a lossless peer
    /// would read a digest naming a claim it has not yet been sent (review of #99, F1).
    pub fn begin_publication(&self) -> Publication {
        self.in_flight
            .fetch_add(1, std::sync::atomic::Ordering::AcqRel);
        Publication(self.in_flight.clone())
    }

    /// Whether a publication of this node's own claims or retractions is in flight. Its frames
    /// were queued before it ended, so a digest queued after this answers false follows them.
    pub fn publication_in_flight(&self) -> bool {
        self.in_flight.load(std::sync::atomic::Ordering::Acquire) != 0
    }

    /// Stops (or resumes) offering this node's own claims to the mesh: its snapshots and
    /// digests then leave them out, and those a peer was offered before are taken back.
    pub fn set_share_own(&mut self, share: bool) {
        self.share_own = share;
    }

    /// Sets each named source's mode and the mode of every other source (ADR-0035). At most
    /// MAX_SOURCE_NAMES names, distinct; refused otherwise, with nothing changed. Kernel
    /// entries follow at their next reconcile; the node sets this once, before it restores.
    pub fn set_source_modes(
        &mut self,
        named: &[(String, SourceMode)],
        default: SourceMode,
    ) -> Result<(), &'static str> {
        if named.len() > MAX_SOURCE_NAMES {
            return Err("more source modes than MAX_SOURCE_NAMES");
        }
        if named
            .iter()
            .enumerate()
            .any(|(i, (n, _))| named.iter().skip(i + 1).any(|(m, _)| m == n))
        {
            return Err("a source is named twice");
        }
        self.default_mode = default;
        let mut sources: Vec<(String, SourceMode)> = named.to_vec();
        for (name, _) in &self.sources {
            if sources.len() < MAX_SOURCE_NAMES && !sources.iter().any(|(n, _)| n == name) {
                sources.push((name.clone(), default));
            }
        }
        // Reasons keep their index: a name kept stays at its place, so remap them.
        let remap: Vec<u8> = self
            .sources
            .iter()
            .map(|(name, _)| {
                sources
                    .iter()
                    .position(|(n, _)| n == name)
                    .and_then(|i| u8::try_from(i).ok())
                    .unwrap_or(DEFAULT_SOURCE)
            })
            .collect();
        for list in self.support.values_mut() {
            for s in list.iter_mut() {
                s.source = remap
                    .get(usize::from(s.source))
                    .copied()
                    .unwrap_or(DEFAULT_SOURCE);
            }
        }
        self.sources = sources;
        Ok(())
    }

    /// Keeps the source-modes file and `--source-mode`'s list for `RELOAD_SOURCE_MODES`.
    pub fn set_modes_config(&mut self, config: crate::source_modes::Config) {
        self.modes_config = Some(config);
    }

    /// The source-modes file and `--source-mode`'s list, if the node was given the file.
    pub fn modes_config(&self) -> Option<crate::source_modes::Config> {
        self.modes_config.clone()
    }

    /// Switches the sources' modes at run time (ADR-0037): `named` as in [`set_source_modes`],
    /// the default mode kept, so a source `named` no longer lists takes the default. Every
    /// applied entry is reconciled at once, so the kernel follows now rather than at a target's
    /// next change; FlowSpec and the mesh read the modes live. Returns the sources whose mode
    /// changed, in table order, then those it evicted from the names table (they take the
    /// default); refused with nothing changed as [`set_source_modes`] refuses. A rewrite the
    /// kernel refuses stays pending, as [`pending`] counts.
    ///
    /// [`set_source_modes`]: Self::set_source_modes
    /// [`pending`]: Self::pending
    pub fn switch_source_modes(
        &mut self,
        named: &[(String, SourceMode)],
        now_ms: u64,
    ) -> Result<Vec<(String, SourceMode)>, &'static str> {
        let before = self.sources.clone();
        let default = self.default_mode;
        self.set_source_modes(named, default)?;
        let mut changed: Vec<(String, SourceMode)> = self
            .sources
            .iter()
            .filter(|(name, mode)| {
                before
                    .iter()
                    .find(|(n, _)| n == name)
                    .map_or(default, |(_, m)| *m)
                    != *mode
            })
            .cloned()
            .collect();
        // A source the table no longer has room for: its reasons fall to the default source,
        // so it now has the default mode (review of #96, F1).
        changed.extend(
            before
                .iter()
                .filter(|(name, mode)| {
                    *mode != default && !self.sources.iter().any(|(n, _)| n == name)
                })
                .map(|(name, _)| (name.clone(), default)),
        );
        if self.sources != before {
            // The names table is in the state file, and set_source_modes may have reordered it.
            self.dirty = true;
        }
        if !changed.is_empty() {
            // Also the targets the never-block policy suspends: no entry here, but a claim on
            // the mesh.
            let nets: HashSet<IpNet> = self
                .applied
                .iter()
                .chain(self.support.keys())
                .copied()
                .collect();
            for net in nets {
                // A failed rewrite stays pending and is retried as any map operation is.
                let _ = self.reconcile(net, now_ms);
            }
        }
        Ok(changed)
    }

    /// The index of `name` among the told-apart sources, adding it (in the default mode) while
    /// there is room; DEFAULT_SOURCE past MAX_SOURCE_NAMES.
    fn source_index(&mut self, name: &str) -> u8 {
        if let Some(i) = self.sources.iter().position(|(n, _)| n == name) {
            return u8::try_from(i).unwrap_or(DEFAULT_SOURCE);
        }
        if self.sources.len() >= MAX_SOURCE_NAMES {
            return DEFAULT_SOURCE;
        }
        self.sources.push((name.to_string(), self.default_mode));
        u8::try_from(self.sources.len() - 1).unwrap_or(DEFAULT_SOURCE)
    }

    /// The mode of the source an index names.
    fn mode_of(&self, source: u8) -> SourceMode {
        self.sources
            .get(usize::from(source))
            .map_or(self.default_mode, |(_, m)| *m)
    }

    /// Whether the kernel entry for `net` only observes (ADR-0035): every effective claim on it
    /// is this node's own detector claim, and none of its live reasons comes from a source in
    /// drop. With no live reason (none kept, or all ended) the default mode decides. Any other
    /// claim (an operator ban, a static block, a peer's claim) acts as before.
    fn observes(&self, net: &IpNet, now_ms: u64) -> bool {
        // With no mode observing, no entry does: the answer without the lookups below, which the
        // node's own digest would make for every own claim under the table lock (measurement
        // 2026-12-15-mass-end-paced).
        if self.default_mode != SourceMode::Observe
            && self.sources.iter().all(|(_, m)| *m != SourceMode::Observe)
        {
            return false;
        }
        let mut own_detector = false;
        for id in self.by_target.get(net).into_iter().flatten() {
            let Some(h) = self.claims.get(id) else {
                continue;
            };
            if !self.effective(id, h, now_ms) {
                continue;
            }
            if h.claim.issuer != self.node_id || h.claim.kind != ClaimKind::Detector {
                return false;
            }
            own_detector = true;
        }
        if !own_detector {
            return false;
        }
        let mut live = self
            .support
            .get(net)
            .into_iter()
            .flatten()
            .filter(|s| s.until.is_none_or(|u| u > now_ms))
            .peekable();
        if live.peek().is_none() {
            return self.default_mode == SourceMode::Observe;
        }
        live.all(|s| self.mode_of(s.source) == SourceMode::Observe)
    }

    /// Whether only observing sources hold `net` (ADR-0035): its kernel entry observes, and this
    /// node's claim on it is not offered to the mesh.
    #[cfg_attr(
        not(test),
        allow(
            dead_code,
            reason = "the node asks `withholds`; tests read the entry's mode"
        )
    )]
    pub fn observes_target(&self, net: IpNet, now_ms: u64) -> bool {
        self.observes(&canonical(net), now_ms)
    }

    /// Whether this node's own claim on `net` goes to the mesh: own claims are shared
    /// (ADR-0018) and some source in drop holds the target (ADR-0035). Only this node's own
    /// reasons count: an operator ban or a peer's claim on the target is no reason to vouch for
    /// it with a claim that would outlive them on every peer.
    pub fn offers_own(&self, net: IpNet, now_ms: u64) -> bool {
        if !self.share_own {
            return false;
        }
        let mut live = self
            .support
            .get(&canonical(net))
            .into_iter()
            .flatten()
            .filter(|s| s.until.is_none_or(|u| u > now_ms))
            .peekable();
        if live.peek().is_none() {
            return self.default_mode == SourceMode::Drop;
        }
        live.any(|s| self.mode_of(s.source) == SourceMode::Drop)
    }

    /// Whether this node holds an own claim on `net` that no peer was offered.
    pub fn withholds(&self, net: IpNet) -> bool {
        self.withheld.contains(&canonical(net))
    }

    /// Follows what this node may offer on `net`: a withheld claim a dropping source holds now
    /// is offered from here on (peers get it with the next repair, or live from the caller),
    /// and an offered one only observing sources hold is queued to be taken back.
    fn follow_offer(&mut self, net: IpNet, now_ms: u64) {
        if self.offers_own(net, now_ms) {
            self.withdrawing.remove(&net);
            if self.withheld.remove(&net) {
                self.dirty = true;
            }
        } else if !self.withheld.contains(&net) && !self.own_standing(net, now_ms).is_empty() {
            self.withdrawing.insert(net);
        }
    }

    /// Takes back offered claims this node no longer stands behind, at most MAX_TICK_SETTLES
    /// targets a call. A peer's copy ends only with a retraction, and a retracted id can never be
    /// offered again, so the claim is replaced here by one with the same end and reason that no
    /// peer was told of: the kernel entry keeps observing, and a source returned to drop offers
    /// that one. Until its turn a claim stays in the snapshot and the digest, so a peer's view
    /// and this node's agree throughout. With no room for the records the rest waits.
    fn withdraw_offers(&mut self, now_ms: u64) {
        for _ in 0..MAX_TICK_SETTLES {
            let Some(net) = self.withdrawing.pop_first() else {
                return;
            };
            if self.offers_own(net, now_ms) {
                continue;
            }
            let own = self.own_standing(net, now_ms);
            let Some(end) = own.iter().map(|(_, end)| *end).reduce(later) else {
                continue;
            };
            if own.len() > MAX_KNOWN_CLAIMS.saturating_sub(self.retractions.len()) {
                self.withdrawing.insert(net);
                return;
            }
            let mut kept = None;
            for (id, claim_end) in own {
                let node = self.node_id;
                self.record_retraction(&id, |r| {
                    if !r.by_nodes.contains(&node) {
                        r.by_nodes.push(node);
                    }
                    r.forget_ms = claim_end;
                });
                let held = self.forget_held(&id);
                if claim_end == end {
                    kept = held.or(kept);
                }
                self.withdrawn.push(id);
            }
            if let Some(old) = kept {
                let claim =
                    self.issue_own(net, ClaimKind::Detector, &old.claim.reason, now_ms, end);
                // The never-block verdict is the target's, as where a claim is shortened.
                if let Some(h) = self.claims.get_mut(&claim.id()) {
                    h.allowed = old.allowed;
                }
            }
            self.withheld.insert(net);
            self.dirty = true;
        }
    }

    /// The claims taken back since the last call, for the caller to tell the mesh. A peer that
    /// misses it repairs by digest: the snapshot lists this node's retractions.
    pub fn take_withdrawn(&mut self) -> Vec<ClaimId> {
        std::mem::take(&mut self.withdrawn)
    }

    /// Applied targets whose kernel entry acts (drops): what FlowSpec may announce (ADR-0035).
    pub fn acting_ips(&self) -> HashSet<IpNet> {
        self.applied
            .iter()
            .filter(|net| !self.entry_modes.get(net).is_some_and(|(obs, _)| *obs))
            .copied()
            .collect()
    }

    /// Keeps the wall-clock offset current (ADR-0017); the owner calls it every tick with
    /// [`wall_offset_ms`]. Held claims keep the end they were given on entry.
    pub fn set_clock_offset(&mut self, wall_minus_local_ms: i64) {
        self.wall_offset_ms = wall_minus_local_ms;
    }

    /// A wall-clock time (signed or persisted) on this table's clock.
    fn to_local(&self, wall_ms: u64) -> u64 {
        let v = i128::from(wall_ms) - i128::from(self.wall_offset_ms);
        v.clamp(0, i128::from(u64::MAX)) as u64
    }

    /// A time on this table's clock as wall-clock time (for claims, the mesh and the state file).
    fn to_wall(&self, local_ms: u64) -> u64 {
        let v = i128::from(local_ms) + i128::from(self.wall_offset_ms);
        v.clamp(0, i128::from(u64::MAX)) as u64
    }

    /// A claim's own end on this table's clock.
    fn end_of(&self, claim: &Claim) -> Option<u64> {
        claim.expires_ms.map(|e| self.to_local(e))
    }

    fn claim_live(&self, claim: &Claim, now_ms: u64) -> bool {
        self.end_of(claim).is_none_or(|e| e > now_ms)
    }

    /// Sets the nodes whose claims may count here (R26-01: an unknown or revoked origin's
    /// claims are known but never enforced).
    pub fn set_pinned(&mut self, pinned: HashSet<u64>, now_ms: u64) {
        self.pinned = Some(pinned);
        let nets: Vec<IpNet> = self.by_target.keys().copied().collect();
        self.settle(nets, now_ms);
    }

    fn origin_trusted(&self, issuer: u64) -> bool {
        issuer == self.node_id || self.pinned.as_ref().is_none_or(|p| p.contains(&issuer))
    }

    /// Sets what peers may impose (ADR-7): `default` for every peer, `per_peer` overrides, and
    /// the quorum for wide prefixes. Applies to enforcement from now on; slot counts and local
    /// ends of claims already adopted are kept. Returns false without changing anything if a
    /// new known-claims share is below what a peer already holds: a reload cannot silently
    /// violate the share or discard claims and their remembered leases.
    pub fn configure_peers(
        &mut self,
        default: Envelope,
        per_peer: HashMap<u64, Envelope>,
        quorum: Quorum,
        now_ms: u64,
    ) -> bool {
        self.configure_peer_state(default, per_peer, quorum, None, now_ms)
    }

    /// Installs trust and envelopes together. A revoked issuer's old envelope is retained only
    /// for its held records: an implicit fallback to a smaller default must not block revocation.
    /// Its claims stop counting immediately, and their lease/retraction memory is preserved.
    pub fn configure_trusted_peers(
        &mut self,
        default: Envelope,
        per_peer: HashMap<u64, Envelope>,
        quorum: Quorum,
        pinned: HashSet<u64>,
        now_ms: u64,
    ) -> bool {
        self.configure_peer_state(default, per_peer, quorum, Some(pinned), now_ms)
    }

    fn configure_peer_state(
        &mut self,
        default: Envelope,
        mut per_peer: HashMap<u64, Envelope>,
        quorum: Quorum,
        pinned: Option<HashSet<u64>>,
        now_ms: u64,
    ) -> bool {
        if let Some(trusted) = &pinned {
            for issuer in self.known_by_issuer.keys() {
                if *issuer != self.node_id && !trusted.contains(issuer) {
                    per_peer.insert(*issuer, *self.envelope(*issuer));
                }
            }
        }
        if self.known_by_issuer.iter().any(|(issuer, known)| {
            *issuer != self.node_id && *known > per_peer.get(issuer).unwrap_or(&default).max_known
        }) {
            return false;
        }
        self.default_envelope = default;
        self.envelopes = per_peer;
        self.quorum = quorum;
        if let Some(pinned) = pinned {
            self.pinned = Some(pinned);
        }
        let nets: Vec<IpNet> = self.by_target.keys().copied().collect();
        self.settle(nets, now_ms);
        true
    }

    fn envelope(&self, issuer: u64) -> &Envelope {
        self.envelopes
            .get(&issuer)
            .unwrap_or(&self.default_envelope)
    }

    fn retracted(&self, id: &ClaimId, held: &Held) -> bool {
        self.retractions
            .get(id)
            .is_some_and(|r| r.operator || r.by_nodes.contains(&held.claim.issuer))
    }

    /// Everything but the quorum: this claim alone may count towards enforcing its target.
    fn counts(&self, id: &ClaimId, held: &Held, now_ms: u64) -> bool {
        held.allowed
            && held.in_quota
            && self.origin_trusted(held.claim.issuer)
            && held.until_ms.is_none_or(|u| u > now_ms)
            && !self.retracted(id, held)
            && (held.claim.issuer == self.node_id
                || self.envelope(held.claim.issuer).admits(&held.net))
    }

    /// Distinct nodes with a counting claim on `net` (this node included).
    fn issuers_on(&self, net: &IpNet, now_ms: u64) -> usize {
        let mut issuers = HashSet::new();
        for id in self.by_target.get(net).into_iter().flatten() {
            if let Some(h) = self.claims.get(id) {
                if self.counts(id, h, now_ms) {
                    issuers.insert(h.claim.issuer);
                }
            }
        }
        issuers.len()
    }

    fn effective(&self, id: &ClaimId, held: &Held, now_ms: u64) -> bool {
        self.counts(id, held, now_ms)
            && (held.claim.issuer == self.node_id
                || !self.quorum.applies(&held.net)
                || self.issuers_on(&held.net, now_ms) >= self.quorum.k)
    }

    /// Why a known claim is not enforced here (for the audit); `None` if it is effective.
    fn hold_reason(&self, id: &ClaimId, held: &Held, now_ms: u64) -> Option<&'static str> {
        if !held.allowed {
            Some("protected")
        } else if !self.origin_trusted(held.claim.issuer) {
            Some("revoked")
        } else if self.retracted(id, held) {
            Some("retracted")
        } else if held.claim.issuer != self.node_id
            && !self.envelope(held.claim.issuer).admits(&held.net)
        {
            Some("envelope")
        } else if held.until_ms.is_some_and(|u| u <= now_ms) {
            Some("expired")
        } else if !held.in_quota {
            Some("quota")
        } else if !self.effective(id, held, now_ms) {
            Some("quorum")
        } else {
            None
        }
    }

    fn retractions_full(&self) -> bool {
        self.retractions.len() >= MAX_KNOWN_CLAIMS
    }

    fn release_slot(&mut self, id: &ClaimId) {
        if let Some(h) = self.claims.get_mut(id) {
            if h.in_quota && h.claim.issuer != self.node_id {
                h.in_quota = false;
                if let Some(n) = self.active_by_issuer.get_mut(&h.claim.issuer) {
                    *n = n.saturating_sub(1);
                }
            }
        }
    }

    fn wanted(&self, net: &IpNet, now_ms: u64) -> bool {
        self.by_target.get(net).is_some_and(|ids| {
            ids.iter().any(|id| {
                self.claims
                    .get(id)
                    .is_some_and(|h| self.effective(id, h, now_ms))
            })
        })
    }

    /// One operation on the kernel's maps, its time added to `kernel_time`.
    fn kernel<T>(&mut self, op: impl FnOnce(&mut B) -> T) -> T {
        let started = std::time::Instant::now();
        let out = op(&mut self.lists);
        self.kernel_time += started.elapsed();
        out
    }

    /// Time spent on the kernel's maps since the last call.
    pub fn take_kernel_time(&mut self) -> Duration {
        std::mem::take(&mut self.kernel_time)
    }

    /// Brings the kernel entry for `net` in line with the claims. `Err` leaves it pending.
    fn reconcile(&mut self, net: IpNet, now_ms: u64) -> Result<(), MapError> {
        self.follow_offer(net, now_ms);
        let want = self.wanted(&net, now_ms);
        let have = self.applied.contains(&net);
        let observe = want && self.observes(&net, now_ms);
        let result = match (want, have) {
            (true, false) => {
                let cause = self.cause(&net, now_ms);
                self.kernel(|l| l.add_observing(net, observe)).map(|()| {
                    self.applied.insert(net);
                    self.applied_at.insert(net, now_ms);
                    self.applied_cause.insert(net, cause);
                    self.entry_modes
                        .insert(net, (observe, EntryModes::default().with(observe)));
                })
            }
            (true, true) => match self.entry_modes.get(&net).copied() {
                // The same entry, rewritten in place: its slot and its count are kept.
                Some((now, seen)) if now != observe => {
                    self.kernel(|l| l.set_observing(net, observe)).map(|()| {
                        self.entry_modes.insert(net, (observe, seen.with(observe)));
                    })
                }
                Some(_) => Ok(()),
                None => self.kernel(|l| l.set_observing(net, observe)).map(|()| {
                    self.entry_modes
                        .insert(net, (observe, EntryModes::default().with(observe)));
                }),
            },
            (false, true) => {
                // Read the entry's effect before it goes (packets arriving in between are lost
                // to the count, not to enforcement).
                let hits = self.kernel(|l| l.hits(net));
                match self.kernel(|l| l.delete(net)) {
                    Ok(()) | Err(MapError::KeyNotFound) => {
                        self.applied.remove(&net);
                        let since = self.applied_at.remove(&net).unwrap_or(now_ms);
                        let cause = self.applied_cause.remove(&net).unwrap_or_default();
                        let modes = self
                            .entry_modes
                            .remove(&net)
                            .map_or(EntryModes::default().with(false), |(_, m)| m);
                        self.record_outcome(Outcome {
                            net,
                            cause,
                            hits,
                            applied_ms: since,
                            removed_ms: now_ms,
                            modes,
                        });
                        Ok(())
                    }
                    Err(e) => Err(e),
                }
            }
            _ => Ok(()),
        };
        if result.is_ok() {
            self.pending.remove(&net);
            self.pending_since.remove(&net);
        } else {
            self.pending.insert(net);
            self.pending_since.entry(net).or_insert(now_ms);
            if self.queued.insert(net) {
                self.retry.push_back(net);
            }
        }
        result
    }

    /// Whether this (source, event id) was recorded within EVENT_MEMORY. Forgets older events
    /// first; records nothing.
    fn event_seen(&mut self, source: &str, event: &str, now_ms: u64) -> bool {
        self.forget_old_events(now_ms);
        self.events.contains_key(&event_key(source, event))
    }

    /// Forgets the events past EVENT_MEMORY. The state file drops them too: a restart by an early
    /// clock would remember them as long as they had left when the file was written.
    fn forget_old_events(&mut self, now_ms: u64) {
        while let Some(&(key, seen)) = self.event_order.front() {
            if age_ms(seen, now_ms) <= ms(EVENT_MEMORY) {
                break;
            }
            self.event_order.pop_front();
            self.dirty = true;
            if self.events.get(&key) == Some(&seen) {
                self.events.remove(&key);
            }
        }
    }

    /// Records an event the table acted on, making room in MAX_EVENTS by forgetting the oldest.
    fn record_event(&mut self, source: &str, event: &str, now_ms: u64) {
        let key = event_key(source, event);
        while self.events.len() >= MAX_EVENTS {
            let Some((old, seen)) = self.event_order.pop_front() else {
                break;
            };
            if self.events.get(&old) == Some(&seen) {
                self.events.remove(&old);
                self.events_evicted += 1;
            }
        }
        self.events.insert(key, past(now_ms));
        self.event_order.push_back((key, past(now_ms)));
        self.dirty = true;
    }

    /// Remembers a detector event; false if the same (source, event id) was seen within
    /// EVENT_MEMORY. Used where seeing the event is itself the effect (retractions); a
    /// detection goes through `detect`, which records the event only if it was acted on.
    pub fn first_sighting(&mut self, source: &str, event: &str, now_ms: u64) -> bool {
        if self.event_seen(source, event, now_ms) {
            return false;
        }
        self.record_event(source, event, now_ms);
        true
    }

    /// A detector's signal, as one step under the table lock: the single implementation used
    /// by the node (`enforce_block_local`) and by audit replay (ADR-0016), so the two cannot
    /// drift. A resend of an event already acted on is a duplicate (a lost ACK, an adapter
    /// restart). A refusal changes nothing: the event is not remembered, so a resend once
    /// capacity frees is decided afresh, and no strike is counted for a block that did not
    /// happen (review 2026-10-05, detector path).
    pub fn detect(
        &mut self,
        net: IpNet,
        reason: &str,
        now_ms: u64,
        event: Option<(&str, &str)>,
        requested: Option<Duration>,
    ) -> Detected {
        self.detect_from(
            net,
            reason,
            now_ms,
            event.map(|(source, _)| source),
            event,
            requested,
        )
    }

    /// [`Self::detect`] with the signal's source named also when it has no event id (a trap, a
    /// line without `#id`), so its reason takes that source's mode (ADR-0035). `source: None`
    /// is the default source.
    pub fn detect_from(
        &mut self,
        net: IpNet,
        reason: &str,
        now_ms: u64,
        source: Option<&str>,
        event: Option<(&str, &str)>,
        requested: Option<Duration>,
    ) -> Detected {
        if let Some((source, id)) = event {
            if self.event_seen(source, id, now_ms) {
                return Detected::Duplicate;
            }
        }
        let key = event.map(|(source, id)| event_key(source, id));
        let told_apart = self.sources.len();
        let source = source.map_or(DEFAULT_SOURCE, |name| self.source_index(name));
        // The file keeps the names: the last place taken by a source whose reason finds no room
        // would otherwise go to another one after a restart.
        self.dirty |= self.sources.len() != told_apart;
        match self.add_detection_from(net, reason, now_ms, key, source, requested) {
            Ok(added) => {
                if let Some((source, id)) = event {
                    self.record_event(source, id, now_ms);
                }
                Detected::Added(added)
            }
            Err(why) => Detected::Refused(why),
        }
    }

    /// Peers' claims that are valid but wait for a slot in their issuer's envelope
    /// (`max_active`, ADR-0007): known here, not enforced yet.
    /// The queues are cleaned lazily, so an entry counts only while its claim still waits.
    pub fn waiting_claims(&self, now_ms: u64) -> usize {
        self.waiting
            .values()
            .flatten()
            .filter(|id| {
                self.claims.get(*id).is_some_and(|h| {
                    !h.in_quota
                        && h.live(now_ms)
                        && !self.retracted(id, h)
                        && self
                            .lease_ends
                            .get(*id)
                            .is_none_or(|(end, _)| *end > now_ms)
                })
            })
            .count()
    }

    /// (remembered event ids, ids forgotten early because the memory was full)
    pub fn event_memory(&self) -> (usize, u64) {
        (self.events.len(), self.events_evicted)
    }

    /// (targets with remembered strikes, targets forgotten early because the memory was full)
    pub fn strike_memory(&self) -> (usize, u64) {
        (self.strikes.len(), self.strikes_evicted)
    }

    /// The count `strike` would return now, without recording it.
    fn next_strike(&self, net: IpNet, now_ms: u64) -> u32 {
        match self.strikes.get(&net) {
            Some(s) if age_ms(s.last, now_ms) <= ms(STRIKE_MEMORY) => s.count.saturating_add(1),
            _ => 1,
        }
    }

    /// Records a strike on `net` and returns its count (at least 1). A new target over
    /// MAX_STRIKES makes room by forgetting the least recently struck ones.
    fn strike(&mut self, net: IpNet, now_ms: u64) -> u32 {
        let had = self
            .strikes
            .get(&net)
            .filter(|s| age_ms(s.last, now_ms) <= ms(STRIKE_MEMORY))
            .map_or(0, |s| s.count);
        let count = had.saturating_add(1);
        self.remember_strikes(net, count, past(now_ms));
        self.dirty = true;
        count
    }

    /// `net` as the latest struck, with `count` strikes, the last at `last`.
    fn remember_strikes(&mut self, net: IpNet, count: u32, last: Past) {
        if !self.strikes.contains_key(&net) {
            while self.strikes.len() >= MAX_STRIKES {
                let Some((old, turn)) = self.strike_order.pop_front() else {
                    break;
                };
                if self.strikes.get(&old).map(|s| s.turn) == Some(turn) {
                    self.strikes.remove(&old);
                    self.strikes_evicted += 1;
                }
            }
        }
        self.strike_turn += 1;
        let turn = self.strike_turn;
        self.strikes.insert(net, Strikes { count, last, turn });
        self.strike_order.push_back((net, turn));
        if self.strike_order_due() {
            let strikes = &self.strikes;
            self.strike_order
                .retain(|(n, turn)| strikes.get(n).map(|s| s.turn) == Some(*turn));
        }
    }

    /// Whether `strike_order` holds enough stale entries to compact (amortized: at most one
    /// compaction per MAX_STRIKES strikes).
    fn strike_order_due(&self) -> bool {
        self.strike_order.len() > 2 * MAX_STRIKES
    }

    /// The earliest claim in force on `net`, as `<who>: <reason>`.
    fn cause(&self, net: &IpNet, now_ms: u64) -> String {
        let first = self
            .by_target
            .get(net)
            .into_iter()
            .flatten()
            .filter_map(|id| {
                self.claims
                    .get(id)
                    .filter(|h| self.effective(id, h, now_ms))
            })
            .min_by_key(|h| (h.claim.issued_ms, h.claim.issuer));
        match first {
            Some(h) => {
                let who = match (h.claim.kind, h.claim.issuer == self.node_id) {
                    (ClaimKind::Static, _) => "static".to_string(),
                    (ClaimKind::Operator, _) => "operator".to_string(),
                    (ClaimKind::Detector, true) => "detector".to_string(),
                    (ClaimKind::Detector, false) => format!("peer {}", h.claim.issuer),
                };
                format!("{}: {}", who, shown(&h.claim.reason, MAX_REASON_BYTES))
            }
            None => "unknown".to_string(),
        }
    }

    fn record_outcome(&mut self, outcome: Outcome) {
        if self.outcomes.len() >= MAX_OUTCOMES {
            self.outcomes.pop_front();
            self.outcomes_dropped += 1;
        }
        self.outcomes.push_back(outcome);
    }

    /// Outcomes of kernel entries removed since the last call, oldest first, and how many were
    /// dropped because nobody collected them in time.
    pub fn take_outcomes(&mut self) -> (Vec<Outcome>, u64) {
        let dropped = std::mem::take(&mut self.outcomes_dropped);
        (self.outcomes.drain(..).collect(), dropped)
    }

    /// Re-checks every known claim against a changed never-block policy (the host's addresses or
    /// gateways moved). A claim whose target became protected stops counting now (its kernel
    /// entry is removed, a peer's slot freed); one whose target is no longer protected counts
    /// again (a peer's claim takes a free slot, or queues for one). Returns the targets no longer blocked.
    #[cfg_attr(
        not(test),
        allow(
            dead_code,
            reason = "the node calls recheck_suspending; pinned witnesses call recheck"
        )
    )]
    pub fn recheck(&mut self, allowed: impl Fn(IpNet) -> bool, now_ms: u64) -> Vec<IpNet> {
        self.recheck_suspending(allowed, now_ms).0
    }

    /// `recheck`, and the targets whose claims stopped counting because they are protected
    /// now, sorted, not one whose block had already ended, ticked or not, also those whose kernel entry could not be removed yet (it is retried):
    /// the node records each as an operator-side correction (monitor's gate, finding
    /// 38a8356ac659 on #86), whether or not the kernel let go of it.
    pub fn recheck_suspending(
        &mut self,
        allowed: impl Fn(IpNet) -> bool,
        now_ms: u64,
    ) -> (Vec<IpNet>, Vec<IpNet>) {
        let changed: Vec<(ClaimId, IpNet, bool)> = self
            .claims
            .iter()
            .map(|(id, h)| (id, h.net, allowed(h.net), h.allowed))
            .filter(|(_, _, ok, was)| ok != was)
            .map(|(id, net, ok, _)| (id.clone(), net, ok))
            .collect();
        let blocked = self.wanted_of(changed.iter().map(|(_, net, _)| *net), now_ms);
        let mut issuers = BTreeSet::new();
        for (id, _, ok) in &changed {
            if let Some(h) = self.claims.get_mut(id) {
                h.allowed = *ok;
            }
        }
        for (id, _, ok) in &changed {
            issuers.extend(self.claims.get(id).map(|h| h.claim.issuer));
            if *ok {
                let queue = self.claims.get(id).and_then(|h| {
                    let waits = h.claim.issuer != self.node_id
                        && !h.in_quota
                        && h.live(now_ms)
                        && !self.retracted(id, h)
                        && self.lease_ends.get(id).is_none_or(|(end, _)| *end > now_ms);
                    waits.then_some(h.claim.issuer)
                });
                if let Some(issuer) = queue {
                    let q = self.waiting.entry(issuer).or_default();
                    if !q.contains(id) {
                        q.push_back(id.clone());
                    }
                }
            } else {
                self.release_slot(id);
            }
        }
        let mut suspended: Vec<IpNet> = changed
            .iter()
            .filter(|(_, net, ok)| !ok && blocked.contains(net))
            .map(|(_, net, _)| *net)
            .collect();
        suspended.sort();
        suspended.dedup();
        // What waits for a slot takes a free one now, not at the next tick: until then the target
        // reads as not blocked, and a lift finds nothing to lift.
        issuers.remove(&self.node_id);
        let ended: Vec<ClaimId> = self
            .claims
            .iter()
            .filter(|(_, h)| h.in_quota && h.over(now_ms) && issuers.contains(&h.claim.issuer))
            .map(|(id, _)| id.clone())
            .collect();
        for id in &ended {
            self.release_slot(id);
        }
        let mut nets: Vec<IpNet> = changed.into_iter().map(|(_, net, _)| net).collect();
        nets.extend(self.admit_waiting(issuers, now_ms));
        (self.release(nets, &blocked, now_ms), suspended)
    }

    /// Remembers where every enforced peer claim's lease ends, also one whose own end lies
    /// within the cap, so a resend after a step back cannot outlast the cap. The end only
    /// ever moves earlier: a lease shortened once (e.g. after a clock step) is not lengthened by
    /// a later restart, so records timed by it (an operator lift) outlive it.
    ///
    /// At MAX_KNOWN_CLAIMS records, the record of a claim no longer held whose horizon comes
    /// first is forgotten early to make room (a held claim's lease is always recorded). That one
    /// claim, resent after a wall-clock step back, may then get a new lease, as after
    /// FORGET_GRACE. There is always such a record: the claim being recorded is the only held
    /// claim without one, and at most MAX_KNOWN_CLAIMS claims are held. Finding it reads every
    /// record once per LEASE_ROOM_BATCH new records (`next_lease_to_forget`), not once for each.
    fn record_lease(&mut self, id: &ClaimId, cap: u64, expires: Option<u64>) {
        match self.lease_ends.get_mut(id) {
            Some((end, _)) => {
                let moved = common::lease::recorded_end(Some(*end), cap);
                if moved != *end {
                    *end = moved;
                    self.dirty = true;
                }
            }
            None => {
                if self.lease_ends.len() >= MAX_KNOWN_CLAIMS {
                    match self.next_lease_to_forget() {
                        Some(other) => {
                            self.lease_ends.remove(&other);
                        }
                        None => return,
                    }
                }
                self.lease_ends.insert(id.clone(), (cap, expires));
                self.dirty = true;
            }
        }
    }

    /// The lease record to forget at the bound: the one of a claim no longer held whose horizon
    /// comes first. It is taken from the last pass's candidates while they hold (still recorded,
    /// still not held: a claim that left `claims` with an earlier horizon emptied them); once
    /// they run out, a pass over every record finds the next LEASE_ROOM_BATCH.
    fn next_lease_to_forget(&mut self) -> Option<ClaimId> {
        while let Some((at, id)) = self.lease_room.pop() {
            let recorded = self
                .lease_ends
                .get(&id)
                .map(|(_, expires)| horizon(*expires));
            if recorded == Some(at) && !self.claims.contains_key(&id) {
                return Some(id);
            }
        }
        let claims = &self.claims;
        let mut free: Vec<(u64, &ClaimId)> = self
            .lease_ends
            .iter()
            .filter(|(other, _)| !claims.contains_key(*other))
            .map(|(other, (_, expires))| (horizon(*expires), other))
            .collect();
        if free.get(LEASE_ROOM_BATCH).is_some() {
            free.select_nth_unstable(LEASE_ROOM_BATCH);
            free.truncate(LEASE_ROOM_BATCH);
        }
        free.sort_unstable_by(|a, b| b.cmp(a));
        let (next, rest) = free.split_last()?;
        self.lease_room_latest = rest.first().unwrap_or(next).0;
        let next = next.1.clone();
        self.lease_room = rest
            .iter()
            .map(|(at, other)| (*at, (*other).clone()))
            .collect();
        Some(next)
    }

    fn insert_held(&mut self, id: ClaimId, held: Held) {
        self.by_target
            .entry(held.net)
            .or_default()
            .insert(id.clone());
        let (issuer, dead) = (held.claim.issuer, held.dead());
        if let Some(old) = self.claims.insert(id, held) {
            self.uncount(&old);
        }
        if dead {
            self.dead += 1;
        } else {
            *self.known_by_issuer.entry(issuer).or_insert(0) += 1;
        }
        // Callers checked the room without the dead (`known`); the map itself keeps its bound too.
        // Only now: forgotten before it, the last claim on this target would take with it what the
        // caller noted for the new one (`withheld`).
        if self.claims.len() > MAX_KNOWN_CLAIMS {
            self.forget_dead(MAX_TICK_SETTLES);
        }
    }

    /// Stops holding a claim: the one place a held claim leaves `claims` (with its target index
    /// and its issuer's count, ADR-0025).
    fn forget_held(&mut self, id: &ClaimId) -> Option<Held> {
        let h = self.claims.remove(id)?;
        if let Some((_, expires)) = self.lease_ends.get(id) {
            if horizon(*expires) < self.lease_room_latest {
                self.lease_room.clear();
            }
        }
        self.uncount(&h);
        if let Some(set) = self.by_target.get_mut(&h.net) {
            set.remove(id);
            if set.is_empty() {
                self.by_target.remove(&h.net);
                self.withheld.remove(&h.net);
            }
        }
        Some(h)
    }

    /// Takes a claim no longer held out of the count it was in.
    fn uncount(&mut self, h: &Held) {
        if h.dead() {
            self.dead = self.dead.saturating_sub(1);
        } else {
            self.forget_known(h.claim.issuer);
        }
    }

    /// Forgets at most `most` dead claims. Each call that reads the table forgets one at least.
    fn forget_dead(&mut self, most: usize) {
        if self.dead == 0 {
            return;
        }
        let dead = self.claims.iter().filter(|(_, h)| h.dead());
        let ids: Vec<ClaimId> = dead.take(most).map(|(id, _)| id.clone()).collect();
        for id in &ids {
            self.forget_held(id);
        }
    }

    /// Claims held that have not ended: what the bounds of ADR-0025 count.
    fn known(&self) -> usize {
        self.claims.len().saturating_sub(self.dead)
    }

    /// Whether the issuer of claim `id` took it back (`issuer` named by the caller: the claim
    /// itself may not be held).
    fn retracted_by_issuer(&self, id: &ClaimId, issuer: u64) -> bool {
        self.retractions
            .get(id)
            .is_some_and(|r| r.by_nodes.contains(&issuer))
    }

    /// A claim its issuer took back can never count again (ADR-0001), so it is not held: only
    /// its retraction record stays, until FORGET_GRACE past the claim's end, and answers for
    /// every later copy (ADR-0025, amendment 2026-10-29). A peer claim's lease record stays to
    /// its own horizon: a peer's retraction is not saved here, so after a restart that record is
    /// what still caps a resent copy (ADR-0003, R26-07). Own claims have no lease record.
    fn forget_retracted(&mut self, id: &ClaimId, issuer: u64) {
        if !self.retracted_by_issuer(id, issuer) {
            return;
        }
        // This node's own claims are retracted only where the caller marks the table dirty
        // (a superseding claim, a detector retraction, an operator lift).
        self.forget_held(id);
    }

    fn forget_known(&mut self, issuer: u64) {
        if let Some(n) = self.known_by_issuer.get_mut(&issuer) {
            *n = n.saturating_sub(1);
            if *n == 0 {
                self.known_by_issuer.remove(&issuer);
            }
        }
    }

    fn known_of(&self, issuer: u64) -> usize {
        self.known_by_issuer.get(&issuer).copied().unwrap_or(0)
    }

    /// Why a new claim of peer `issuer` would find no room here, if it would (ADR-0025): the
    /// table is full, peers together reached `MAX_KNOWN_CLAIMS - OWN_RESERVE` (this node's own
    /// room stays free), or `issuer` used its share. A refused claim is not held, so its issuer
    /// may resend it once room frees.
    fn no_room_for(&self, issuer: u64) -> Option<&'static str> {
        if self.known() >= MAX_KNOWN_CLAIMS {
            return Some(TOO_MANY_CLAIMS);
        }
        let peers_known = self.known().saturating_sub(self.known_of(self.node_id));
        if peers_known >= MAX_KNOWN_CLAIMS - OWN_RESERVE {
            return Some(TOO_MANY_CLAIMS);
        }
        if self.known_of(issuer) >= self.envelope(issuer).max_known {
            return Some(PEER_SHARE_FULL);
        }
        None
    }

    /// Remembers a peer's claim refused for want of room, within MAX_REFUSED_CLAIMS.
    fn note_refused(&mut self, id: ClaimId, issuer: u64, end: Option<u64>) {
        let ids = self.refused.entry(issuer).or_default();
        if let Some(known) = ids.get_mut(&id) {
            *known = end;
        } else if self.refused_count < MAX_REFUSED_CLAIMS {
            ids.insert(id, end);
            self.refused_count += 1;
        }
        if ids.is_empty() {
            self.refused.remove(&issuer);
        }
    }

    /// Forgets a refused claim of `issuer` (held now, or taken back by its issuer).
    fn forget_refused(&mut self, issuer: u64, id: &ClaimId) {
        if let Some(ids) = self.refused.get_mut(&issuer) {
            if ids.remove(id).is_some() {
                self.refused_count = self.refused_count.saturating_sub(1);
            }
            if ids.is_empty() {
                self.refused.remove(&issuer);
            }
        }
    }

    /// Refused claims remembered (`refused`), for tests and the memory measurement.
    #[cfg(test)]
    fn refused_len(&self) -> usize {
        self.refused.values().map(HashMap::len).sum()
    }

    /// Creates and holds a new claim of this node's (the caller checked MAX_KNOWN_CLAIMS).
    fn issue_own(
        &mut self,
        net: IpNet,
        kind: ClaimKind,
        reason: &str,
        now_ms: u64,
        end: Option<u64>,
    ) -> Claim {
        let mut claim = Claim {
            issuer: self.node_id,
            kind,
            target: show(&net),
            issued_ms: self.to_wall(now_ms),
            expires_ms: end.map(|e| self.to_wall(e)),
            reason: bounded_reason(reason),
        };
        // A claim's id is the hash of its bytes. A new decision byte-identical to one already
        // taken back (same target, reason and end, in the same millisecond) would be born
        // retracted: added and reported applied, yet never in force (NODE-D1, NODE-R4). It is
        // issued a millisecond later instead. So is one identical to a claim still held, which the
        // wall clock gives when it steps back by the time since (ADR-0017): taking back the older
        // claim would take this one. Both maps are bounded and every step is another time, past the
        // last one too, so a free id is found: a clock or a log may name u64::MAX.
        while self.retractions.contains_key(&claim.id()) || self.claims.contains_key(&claim.id()) {
            claim.issued_ms = claim.issued_ms.wrapping_add(1);
        }
        self.insert_held(
            claim.id(),
            Held {
                until_ms: end,
                end_local: end,
                claim: claim.clone(),
                net,
                allowed: true,
                in_quota: true,
                ended: false,
            },
        );
        claim
    }

    /// Whether a reason for `net` finds no room: a new target past MAX_SUPPORT_TARGETS, or once
    /// MAX_SUPPORT_REASONS are taken.
    fn support_refuses(&self, net: &IpNet) -> bool {
        !self.support.contains_key(net)
            && (self.support.len() >= MAX_SUPPORT_TARGETS
                || self.support_reasons >= MAX_SUPPORT_REASONS)
    }

    /// Remembers why this node holds its own detector block on `net` (ADR-0019).
    #[cfg_attr(not(test), allow(dead_code))]
    fn note_support(&mut self, net: IpNet, event: Option<[u8; 16]>, until: Option<u64>) {
        self.note_support_from(net, event, until, DEFAULT_SOURCE);
    }

    /// [`Self::note_support`] for a reason of `source` (ADR-0035). Where two reasons share one
    /// slot, the slot keeps a source in drop if either is: merging never turns a dropping
    /// reason into an observing one.
    fn note_support_from(
        &mut self,
        net: IpNet,
        event: Option<[u8; 16]>,
        until: Option<u64>,
        source: u8,
    ) {
        if self.support_refuses(&net) {
            return;
        }
        // Whether each source index drops, without borrowing the table under `list`.
        let mut dropping = [self.default_mode == SourceMode::Drop; 256];
        for (slot, (_, mode)) in dropping.iter_mut().zip(self.sources.iter()) {
            *slot = *mode == SourceMode::Drop;
        }
        let drops_at = move |i: u8| dropping.get(usize::from(i)).copied().unwrap_or(false);
        let drops = drops_at(source);
        let merged = |kept: u8| -> u8 {
            if drops_at(kept) || !drops {
                kept
            } else {
                source
            }
        };
        let full = self.support_reasons >= MAX_SUPPORT_REASONS;
        let list = self.support.entry(net).or_default();
        let before = list.len();
        if let Some(s) = list.iter_mut().find(|s| s.event == event) {
            s.until = later(s.until, until);
            s.source = merged(s.source);
        } else if full {
            // Every reason slot is taken: the new reason holds in the target's anonymous slot,
            // or turns its earliest-ending reason into one. The count does not grow.
            let slot = list.iter().position(|s| s.event.is_none()).or_else(|| {
                list.iter()
                    .enumerate()
                    .min_by_key(|(_, s)| s.until.unwrap_or(u64::MAX))
                    .map(|(i, _)| i)
            });
            if let Some(s) = slot.and_then(|i| list.get_mut(i)) {
                s.event = None;
                s.until = later(s.until, until);
                s.source = merged(s.source);
            }
        } else {
            while list.len() >= MAX_SUPPORT_PER_TARGET {
                // The earliest-ending retractable reason becomes anonymous: it keeps holding.
                let Some(i) = list
                    .iter()
                    .enumerate()
                    .filter(|(_, s)| s.event.is_some())
                    .min_by_key(|(_, s)| s.until.unwrap_or(u64::MAX))
                    .map(|(i, _)| i)
                else {
                    break;
                };
                let old = list.remove(i);
                let old_drops = drops_at(old.source);
                match list.iter_mut().find(|s| s.event.is_none()) {
                    Some(anon) => {
                        anon.until = later(anon.until, old.until);
                        if old_drops && !drops_at(anon.source) {
                            anon.source = old.source;
                        }
                    }
                    None => list.push(Support {
                        event: None,
                        until: old.until,
                        source: old.source,
                    }),
                }
            }
            match (event, list.iter_mut().find(|s| s.event.is_none())) {
                (None, Some(anon)) => {
                    anon.until = later(anon.until, until);
                    anon.source = merged(anon.source);
                }
                _ => list.push(Support {
                    event,
                    until,
                    source,
                }),
            }
        }
        let after = list.len();
        self.support_reasons = self
            .support_reasons
            .saturating_add(after)
            .saturating_sub(before);
        self.dirty = true;
    }

    /// Drops the reasons for `net` that ran out, as the next tick would: before another is noted,
    /// so that an ended reason neither takes the slot of a live one (whose retraction would then
    /// find nothing to take back) nor lends it its source. The caller reconciles `net`.
    fn forget_ended_support(&mut self, net: IpNet, now_ms: u64) {
        let Some(list) = self.support.get_mut(&net) else {
            return;
        };
        let before = list.len();
        list.retain(|s| s.until.is_none_or(|u| u > now_ms));
        let (left, empty) = (list.len(), list.is_empty());
        self.support_reasons = self
            .support_reasons
            .saturating_add(left)
            .saturating_sub(before);
        self.dirty |= left != before;
        if empty {
            self.support.remove(&net);
        }
    }

    /// A detector takes back one of its events (ADR-0019). The event stops holding the block;
    /// this node's own detector claims on `net` (also those the protected set suspends here,
    /// ADR-0012) are retracted mesh-wide only when no other
    /// reason (another event, of any source, or one without an id) still holds it, and are
    /// replaced by a shorter claim when the remaining reasons end earlier. A retraction that
    /// arrives before its signal is remembered, so the signal adds nothing.
    pub fn retract_detection(
        &mut self,
        source: &str,
        id: &str,
        net: IpNet,
        now_ms: u64,
    ) -> DetectorRetraction {
        let out = self.retract_detection_inner(source, id, canonical(net), now_ms);
        if let Some(i) = RETRACTION_RESULTS.iter().position(|l| *l == out.label()) {
            if let Some(c) = self.retraction_counts.get_mut(i) {
                *c += 1;
            }
        }
        out
    }

    fn retract_detection_inner(
        &mut self,
        source: &str,
        id: &str,
        net: IpNet,
        now_ms: u64,
    ) -> DetectorRetraction {
        // Sources are alphanumeric with - and _, so "<source>/retract" names no real source.
        let retract_source = format!("{}/retract", source);
        if self
            .events
            .get(&event_key(&retract_source, id))
            .is_some_and(|seen| age_ms(*seen, now_ms) <= ms(EVENT_MEMORY))
        {
            return DetectorRetraction::Duplicate;
        }
        let key = event_key(source, id);
        // A reason that ran out holds nothing, whether or not a tick has dropped it yet: the
        // answer follows from the times, so audit replay gives it too (ADR-0016).
        let holds = |s: &Support| s.event == Some(key) && s.until.is_none_or(|u| u > now_ms);
        let supported = self
            .support
            .get(&net)
            .is_some_and(|list| list.iter().any(holds));
        // Every own detector claim that still stands, also one the protected set suspends now
        // (ADR-0012): it would come back when the target leaves the host, and peers that
        // adopted it enforce it meanwhile, so the retraction must reach it too.
        let own = if supported {
            self.own_standing(net, now_ms)
        } else {
            Vec::new()
        };
        let remaining = self.support.get(&net).and_then(|list| {
            list.iter()
                .filter(|s| s.event != Some(key) && s.until.is_none_or(|u| u > now_ms))
                .map(|s| s.until)
                .reduce(later)
        });
        let longest = own.iter().map(|(_, e)| *e).reduce(later).flatten();
        let shortening = matches!(remaining, Some(Some(end)) if longest.is_none_or(|l| end < l));
        // Admission is checked before removing support or recording a replay marker.
        // The table lock makes these reservations valid until the records are inserted.
        if !own.is_empty() && (remaining.is_none() || shortening) {
            let needed = own
                .iter()
                .filter(|(id, _)| !self.retractions.contains_key(id))
                .count();
            let short = needed > MAX_KNOWN_CLAIMS.saturating_sub(self.retractions.len());
            let records_fit = !short
                && own.iter().all(|(id, _)| {
                    self.retractions.get(id).is_none_or(|r| {
                        r.operator
                            || r.by_nodes.contains(&self.node_id)
                            || r.by_nodes.len() < MAX_RETRACTORS
                    })
                });
            if !records_fit || (shortening && self.known() >= MAX_KNOWN_CLAIMS) {
                return self.retraction_refused(needed, short);
            }
        }
        if !self.first_sighting(&retract_source, id, now_ms) {
            return DetectorRetraction::Duplicate;
        }
        let removed = self.support.get_mut(&net).and_then(|list| {
            let i = list.iter().position(holds)?;
            Some(list.remove(i))
        });
        if removed.is_some() {
            self.support_reasons = self.support_reasons.saturating_sub(1);
        } else {
            return if self.first_sighting(source, id, now_ms) {
                DetectorRetraction::BeforeSignal
            } else {
                DetectorRetraction::NotHolding
            };
        }
        self.dirty = true;
        if self.support.get(&net).is_some_and(|l| l.is_empty()) {
            self.support.remove(&net);
        }
        // The reasons left may all observe now (ADR-0035): the entry follows. A failed write
        // stays pending and is retried.
        let _ = self.reconcile(net, now_ms);
        if own.is_empty() {
            return DetectorRetraction::NotHolding;
        }
        let reissued = match remaining {
            None => None,
            // The rest holds at least as long as the running block: nothing changes.
            Some(None) => return DetectorRetraction::StillHeld,
            Some(Some(end)) if longest.is_none_or(|l| end < l) => {
                let (reason, allowed) = own
                    .iter()
                    .filter_map(|(id, _)| self.claims.get(id))
                    .max_by_key(|h| h.end_local.unwrap_or(u64::MAX))
                    .map(|h| (h.claim.reason.clone(), h.allowed))
                    .unwrap_or_default();
                // Issued before the old claims go, so the target is never unblocked between.
                let claim = self.issue_own(net, ClaimKind::Detector, &reason, now_ms, Some(end));
                // The never-block verdict is the target's, not the claim's: a shorter claim on a
                // target the protected set suspends stays suspended until `recheck` says otherwise.
                if let Some(h) = self.claims.get_mut(&claim.id()) {
                    h.allowed = allowed;
                }
                Some(claim)
            }
            Some(Some(_)) => return DetectorRetraction::StillHeld,
        };
        let retracted: Vec<ClaimId> = own.into_iter().map(|(id, _)| id).collect();
        let unblocked = self.retract(self.node_id, &retracted, now_ms);
        DetectorRetraction::Lifted {
            retracted,
            reissued,
            unblocked,
        }
    }

    /// Retractions handled, by result ([`RETRACTION_RESULTS`] order).
    /// A peer's retractions past `MAX_PEER_RETRACTIONS`, in `PEER_RETRACTION_OVERFLOW` order.
    pub fn peer_retraction_overflow(&self) -> [u64; PEER_RETRACTION_OVERFLOW.len()] {
        self.peer_retraction_overflow
    }

    pub fn detector_retractions(&self) -> [u64; RETRACTION_RESULTS.len()] {
        self.retraction_counts
    }

    /// Retained retraction records partitioned into `(own, peer)`: a record is `own` if this
    /// node's operator or node id retracted the claim, else `peer`.
    pub fn retraction_records_by_scope(&self) -> (usize, usize) {
        let peer = self.retractions.len().saturating_sub(self.own_records);
        (self.own_records, peer)
    }

    /// Own retractions refused for want of a record while own records still fitted the reserve.
    pub fn retractions_refused_below_reserve(&self) -> u64 {
        self.refused_below_reserve
    }

    /// Writes the retraction record of `id`, new or held, and keeps `own_records`. The caller has
    /// found the room. An own record is saved: a change of it, also of its end alone, which a peer's
    /// retraction of the same claim moves, marks the table changed.
    fn record_retraction(&mut self, id: &ClaimId, write: impl FnOnce(&mut Retraction)) {
        let node = self.node_id;
        let saved = |r: &Retraction| {
            r.own(node)
                .then(|| (r.operator, r.by_nodes.contains(&node), r.forget_ms))
        };
        let r = self.retractions.entry(id.clone()).or_default();
        let was = saved(r);
        write(r);
        let is = saved(r);
        if was.is_none() && is.is_some() {
            self.own_records += 1;
        }
        if was != is {
            self.dirty = true;
        }
    }

    /// This node's retraction found no room. With `needed` records short while its own still fit
    /// `OWN_RESERVE`, a peer holds room kept for this node: counted, and expected never.
    fn retraction_refused(&mut self, needed: usize, records_short: bool) -> DetectorRetraction {
        let (own, peer) = self.retraction_records_by_scope();
        if records_short && own.saturating_add(needed) <= OWN_RESERVE {
            self.refused_below_reserve += 1;
        }
        log::debug!(
            "own retraction refused: records_short={} needed={} own={} peer={} claims={}",
            records_short,
            needed,
            own,
            peer,
            self.claims.len()
        );
        DetectorRetraction::Refused
    }

    /// Retained peer-claim lease bound records.
    pub fn lease_records(&self) -> usize {
        self.lease_ends.len()
    }

    /// A decision made on this node. The caller has checked the never-block policy.
    ///
    /// Repeats are coalesced (R26-05): a repeat adds a claim only if it would extend this node's
    /// longest own claim on the target by at least a quarter of its lifetime (so escalation still
    /// doubles the block, and a target at the cap gets a new claim at most every max/4). When a new detector claim does outlast the older ones, they are retracted
    /// mesh-wide, so a target carries a handful of own claims however often it is signalled.
    /// A new claim beyond MAX_KNOWN_CLAIMS is refused.
    pub fn add_local(
        &mut self,
        net: IpNet,
        kind: ClaimKind,
        reason: &str,
        now_ms: u64,
    ) -> Result<Added, &'static str> {
        self.add_claim(net, kind, reason, now_ms, None, DEFAULT_SOURCE, None)
    }

    /// A detector's decision (ADR-0019). `event`: the key of its (source, id), so the source
    /// can take it back ([`Self::retract_detection`]); `None` for a reason without an id.
    /// `source`: the source that gave it (ADR-0035); an observing source's reason that finds no
    /// room is refused (NO_ROOM_FOR_OBSERVE). `requested`: the source's own duration (T2), used
    /// within `--block-ttl-max` instead of this node's escalation (the source escalated
    /// already), and no strike is taken.
    fn add_detection_from(
        &mut self,
        net: IpNet,
        reason: &str,
        now_ms: u64,
        event: Option<[u8; 16]>,
        source: u8,
        requested: Option<Duration>,
    ) -> Result<Added, &'static str> {
        if self.mode_of(source) == SourceMode::Observe && self.support_refuses(&canonical(net)) {
            return Err(NO_ROOM_FOR_OBSERVE);
        }
        self.add_claim(
            net,
            ClaimKind::Detector,
            reason,
            now_ms,
            event,
            source,
            requested,
        )
    }

    /// This node's own effective claims of `kind` on `net`, with their local ends.
    fn own_effective(
        &self,
        net: IpNet,
        kind: ClaimKind,
        now_ms: u64,
    ) -> Vec<(ClaimId, Option<u64>)> {
        self.by_target
            .get(&net)
            .into_iter()
            .flatten()
            .filter_map(|id| {
                let h = self.claims.get(id)?;
                (h.claim.issuer == self.node_id
                    && h.claim.kind == kind
                    && self.effective(id, h, now_ms))
                .then(|| (id.clone(), h.end_local))
            })
            .collect()
    }

    /// This node's own detector claims on `net` that still stand (not retracted, not past their
    /// local end), whether or not the never-block policy suspends them now. Unlike
    /// [`Self::own_effective`] this includes a claim that is not enforced here only because its
    /// target is protected: it is still in force on peers and returns here when `recheck` allows.
    fn own_standing(&self, net: IpNet, now_ms: u64) -> Vec<(ClaimId, Option<u64>)> {
        self.by_target
            .get(&net)
            .into_iter()
            .flatten()
            .filter_map(|id| {
                let h = self.claims.get(id)?;
                (h.claim.issuer == self.node_id
                    && h.claim.kind == ClaimKind::Detector
                    && h.until_ms.is_none_or(|u| u > now_ms)
                    && !self.retracted(id, h))
                .then(|| (id.clone(), h.end_local))
            })
            .collect()
    }

    #[allow(clippy::too_many_arguments)]
    fn add_claim(
        &mut self,
        net: IpNet,
        kind: ClaimKind,
        reason: &str,
        now_ms: u64,
        event: Option<[u8; 16]>,
        source: u8,
        requested: Option<Duration>,
    ) -> Result<Added, &'static str> {
        let net = canonical(net);
        // The strike that sets this TTL is recorded only once the claim stands (a refusal
        // below must not escalate the next block's TTL).
        let mut strike_due = false;
        let ttl = match kind {
            ClaimKind::Static | ClaimKind::Operator => None,
            ClaimKind::Detector if self.policy.base.is_zero() => None,
            ClaimKind::Detector => match requested {
                Some(r) => Some(r.min(self.policy.max)),
                None => {
                    strike_due = true;
                    let strikes = self.next_strike(net, now_ms);
                    let factor = 1u32.checked_shl(strikes - 1).unwrap_or(u32::MAX);
                    Some(self.policy.base.saturating_mul(factor).min(self.policy.max))
                }
            },
        };
        let new_end = ttl.map(|t| now_ms.saturating_add(ms(t)));
        // This node's own effective claims of the same kind on the target.
        let own = self.own_effective(net, kind, now_ms);
        let longest = own.iter().map(|(_, e)| *e).max_by(|a, b| match (a, b) {
            (None, None) => std::cmp::Ordering::Equal,
            (None, _) => std::cmp::Ordering::Greater,
            (_, None) => std::cmp::Ordering::Less,
            (Some(x), Some(y)) => x.cmp(y),
        });
        if let Some(longest) = longest {
            let enough = match (longest, new_end, ttl) {
                (None, _, _) => true,
                (Some(_), None, _) => false,
                // A new claim only if it extends the block by at least a quarter of its lifetime.
                (Some(have), Some(want), Some(t)) => want < have.saturating_add(ms(t) / 4),
                (Some(have), Some(want), None) => have >= want,
            };
            let running = own
                .iter()
                .find(|(_, e)| *e == longest)
                .and_then(|(id, _)| self.claims.get(id))
                .map(|h| (h.claim.clone(), h.end_local));
            if let Some((claim, end)) = running.filter(|_| enough) {
                if kind == ClaimKind::Detector {
                    self.forget_ended_support(net, now_ms);
                    self.note_support_from(net, event, new_end, source);
                }
                if strike_due {
                    self.strike(net, now_ms);
                }
                let applied = self.reconcile(net, now_ms);
                let left = end.map(|e| Duration::from_millis(e.saturating_sub(now_ms)));
                return Ok(Added {
                    claim,
                    ttl: left,
                    applied,
                    new: false,
                });
            }
        }
        if self.known() >= MAX_KNOWN_CLAIMS {
            return Err(TOO_MANY_CLAIMS);
        }
        if strike_due {
            self.strike(net, now_ms);
        }
        if kind == ClaimKind::Detector && self.own_standing(net, now_ms).is_empty() {
            // The first own claim on the target: no peer has one, and none gets one until the
            // reconcile below finds that a reason may offer it (`follow_offer`). What waited to
            // be taken back here is over.
            self.withheld.insert(net);
            self.withdrawing.remove(&net);
        }
        let claim = self.issue_own(net, kind, reason, now_ms, new_end);
        if kind == ClaimKind::Detector {
            self.forget_ended_support(net, now_ms);
            self.note_support_from(net, event, new_end, source);
        }
        // Older own detector claims the new one outlasts are redundant: take them back.
        if kind == ClaimKind::Detector {
            let outlasted: Vec<ClaimId> = own
                .iter()
                .filter(|(_, e)| match (e, new_end) {
                    (Some(e), Some(n)) => *e <= n,
                    (_, None) => true,
                    (None, Some(_)) => false,
                })
                .map(|(id, _)| id.clone())
                .collect();
            if !outlasted.is_empty() {
                self.retract(self.node_id, &outlasted, now_ms);
            }
        }
        if kind != ClaimKind::Static {
            self.dirty = true;
        }
        let applied = self.reconcile(net, now_ms);
        Ok(Added {
            claim,
            ttl,
            applied,
            new: true,
        })
    }

    /// A claim from a peer (live or in a snapshot). `allowed` is the local never-block verdict.
    pub fn adopt(&mut self, claim: Claim, allowed: bool, now_ms: u64) -> Adoption {
        if claim.kind != ClaimKind::Detector {
            return Adoption::Refused("only detector claims are shared");
        }
        let Some(net) = claim.net() else {
            return Adoption::Refused("target is not canonical");
        };
        if claim.reason.len() > MAX_REASON_BYTES {
            return Adoption::Refused("reason too long");
        }
        if claim.issuer == self.node_id {
            return Adoption::Refused("claims to be issued by this node");
        }
        let id = claim.id();
        if self.claims.get(&id).is_some_and(|h| h.live(now_ms)) {
            return Adoption::Known;
        }
        if !self.claim_live(&claim, now_ms) {
            return Adoption::Refused("expired");
        }
        // Ended here and live again (the wall clock stepped back): the copy held before leaves its
        // slot and the counts first, as a tick would have made it.
        self.forget_ended(&id, now_ms);
        // Taken back by its issuer before it arrived: its record answers for it, and it is
        // not held (`forget_retracted`), so it takes no known-claims room or share.
        if self.retracted_by_issuer(&id, claim.issuer) {
            return Adoption::Held("retracted");
        }
        if let Some(why) = self.no_room_for(claim.issuer) {
            self.note_refused(id, claim.issuer, claim.expires_ms);
            return Adoption::Refused(why);
        }
        self.forget_refused(claim.issuer, &id);
        let envelope = *self.envelope(claim.issuer);
        // A claim already given a lease here (before a restart) keeps that lease's end: the
        // local cap bounds a claim's total effect, not each lifetime of this process (R26-07).
        let cap = common::lease::cap(
            now_ms,
            ms(self.policy.max.min(envelope.max_ttl)),
            self.lease_ends.get(&id).map(|(end, _)| *end),
        );
        let end_local = self.end_of(&claim);
        let until_ms = Some(common::lease::until(end_local, cap));
        // Only a claim that could count takes a slot or waits for one: not one whose lease ran
        // out (before a restart), one the local policy refuses, or one already retracted (a
        // lifted claim resent by its issuer must not use up the issuer's quota).
        let lease_over = cap <= now_ms;
        let retracted = self
            .retractions
            .get(&id)
            .is_some_and(|r| r.operator || r.by_nodes.contains(&claim.issuer));
        let could_count = !lease_over && allowed && !retracted;
        // An entry that only waits to be removed blocks for no claim: this one enforces anew.
        let was = self.applied.contains(&net) && self.wanted(&net, now_ms);
        let issuer = claim.issuer;
        // A slot whose claim ran out since the last tick is freed by the next one: looking for it here
        // would read the whole table for each claim a peer sends past its quota.
        let active = self.active_by_issuer.entry(issuer).or_insert(0);
        let in_quota = could_count && *active < envelope.max_active;
        if in_quota {
            *active += 1;
            // The lease starts with enforcement; a waiting claim records it when it gets a slot.
            self.record_lease(&id, cap, end_local);
        } else if could_count {
            self.waiting
                .entry(issuer)
                .or_default()
                .push_back(id.clone());
        }
        self.insert_held(
            id.clone(),
            Held {
                claim,
                net,
                until_ms,
                end_local,
                allowed,
                in_quota,
                ended: lease_over,
            },
        );
        let result = self.reconcile(net, now_ms);
        let reason = self
            .claims
            .get(&id)
            .and_then(|held| self.hold_reason(&id, held, now_ms));
        match (result, reason) {
            (Ok(()), None) if !was && self.applied.contains(&net) => Adoption::Enforced,
            (Ok(()), None) => Adoption::Held("already blocked"),
            (Err(_), None) => Adoption::Held("map"),
            (_, Some(why)) => Adoption::Held(why),
        }
    }

    /// `issuer` (the authenticated sender) takes back its own claims. Retractions of claims it
    /// did not issue have no effect; retractions of claims not seen yet are kept, so a claim
    /// that arrives after its retraction stays retracted. Returns targets no longer blocked.
    pub fn retract(&mut self, issuer: u64, ids: &[ClaimId], now_ms: u64) -> Vec<IpNet> {
        let mut touched = Vec::new();
        let mut blocked = HashSet::new();
        for id in ids {
            if id.len() > CLAIM_ID_BYTES {
                self.peer_retraction_overflow[1] += 1;
                continue;
            }
            self.forget_refused(issuer, id);
            let unseen = Some(now_ms.saturating_add(ms(self.policy.max)));
            let own_claim = self
                .claims
                .get(id)
                .is_some_and(|h| h.claim.issuer == issuer);
            let forget_ms = match self.claims.get(id) {
                Some(h) if h.live(now_ms) && !own_claim => continue,
                Some(h) if own_claim => {
                    // One that ended is as one not held, but its entry may still wait for a tick.
                    touched.push(h.net);
                    blocked.extend(self.wanted_of([h.net], now_ms));
                    if h.live(now_ms) {
                        h.end_local
                    } else {
                        unseen
                    }
                }
                // Not held, or another node's that ended: this one's word on it moves nothing, not
                // even an entry that waits for the tick.
                _ => unseen,
            };
            // R26-03: a new record takes the claim's end (or a bounded wait for an unseen claim);
            // "forever" only where the claim itself never expires. Merging keeps the later end.
            // A peer's records stop at MAX_PEER_RETRACTIONS: the rest is this node's own room
            // (its own retractions come here too, admitted beforehand by `retract_detection`).
            let own = issuer == self.node_id;
            let room = if own {
                MAX_KNOWN_CLAIMS
            } else {
                MAX_PEER_RETRACTIONS
            };
            if !self.retractions.contains_key(id) && self.retractions.len() >= room {
                // No room for a peer's record. A claim held here is still lifted (kept, it would
                // block until its end what its issuer took back); with no record, a later copy
                // is answered as after FORGET_GRACE. An id not held here is not remembered.
                if own {
                    continue;
                }
                if own_claim {
                    // One that ended is lifted by nobody: it counts as an id not held.
                    if self.claims.get(id).is_some_and(|h| h.live(now_ms)) {
                        self.peer_retraction_overflow[0] += 1;
                    } else {
                        self.peer_retraction_overflow[1] += 1;
                    }
                    self.release_slot(id);
                    self.forget_held(id);
                } else {
                    self.peer_retraction_overflow[1] += 1;
                }
                continue;
            }
            let new = !self.retractions.contains_key(id);
            self.record_retraction(id, |r| {
                if !r.by_nodes.contains(&issuer) && r.by_nodes.len() < MAX_RETRACTORS {
                    r.by_nodes.push(issuer);
                }
                r.forget_ms = match (r.forget_ms, forget_ms) {
                    (Some(a), Some(b)) => Some(a.max(b)),
                    _ if new => forget_ms,
                    _ => None,
                };
            });
            if own_claim {
                self.release_slot(id);
                self.forget_retracted(id, issuer);
            }
        }
        self.release(touched, &blocked, now_ms)
    }

    /// Those of `nets` a claim blocks now.
    fn wanted_of(&self, nets: impl IntoIterator<Item = IpNet>, now_ms: u64) -> HashSet<IpNet> {
        nets.into_iter()
            .filter(|net| self.wanted(net, now_ms))
            .collect()
    }

    /// [`Self::settle`] after claims were taken away: returns the targets that were `blocked`
    /// before and are no longer. An entry whose claims had already ended goes too, unnamed: when a
    /// tick would have removed it decides nothing of what is answered or logged.
    fn release(&mut self, nets: Vec<IpNet>, blocked: &HashSet<IpNet>, now_ms: u64) -> Vec<IpNet> {
        let mut lifted = self.settle(nets, now_ms);
        lifted.retain(|net| blocked.contains(net));
        lifted
    }

    fn settle(&mut self, mut touched: Vec<IpNet>, now_ms: u64) -> Vec<IpNet> {
        touched.sort();
        touched.dedup();
        let mut lifted = Vec::new();
        for net in touched {
            self.settle_pacer.mark_settled(&net);
            let before = self.applied.contains(&net);
            let _ = self.reconcile(net, now_ms);
            if before && !self.applied.contains(&net) {
                lifted.push(net);
            }
        }
        lifted
    }

    fn lift_ids(&mut self, ids: Vec<ClaimId>, now_ms: u64) -> Lifted {
        let mut out = Lifted::default();
        for id in ids {
            // A dead one holds nothing here or anywhere, buried by a tick yet or not: no record
            // is spent on it, and it does not count as lifted.
            let Some(h) = self.claims.get(&id).filter(|h| h.live(now_ms)) else {
                continue;
            };
            if h.claim.kind == ClaimKind::Operator {
                // Local only: no copy exists anywhere else, so it can simply go.
                self.forget_held(&id);
                out.claims += 1;
                continue;
            }
            let own_detector =
                h.claim.issuer == self.node_id && h.claim.kind == ClaimKind::Detector;
            // Kept as long as the claim can live anywhere (not just its local lease: a claim
            // that never had one, e.g. one waiting for a slot, would get a fresh lease when it
            // is resent after the record is gone). A claim that never expires keeps it for good.
            let forget_ms = h.end_local;
            let node = self.node_id;
            self.record_retraction(&id, |r| {
                if !r.operator {
                    out.claims += 1;
                }
                r.operator = true;
                r.forget_ms = forget_ms;
                if own_detector && !r.by_nodes.contains(&node) {
                    r.by_nodes.push(node);
                }
            });
            if own_detector {
                self.forget_retracted(&id, self.node_id);
                out.retracted.push(id);
            } else {
                self.release_slot(&id);
            }
        }
        self.dirty = true;
        out
    }

    /// Operator unban (ADR-1/ADR-2): lifts every claim on `net` except `--block`, here, for as
    /// long as those claims could live anywhere; this node's own detector claims are retracted
    /// mesh-wide. A later, new decision about `net` is a different claim and is not affected.
    pub fn lift(&mut self, net: IpNet, now_ms: u64) -> Result<Lifted, LiftError> {
        self.lift_known(net, now_ms, false)
    }

    /// A lift the audit log records: it succeeded, also where the block it lifted was a peer's,
    /// which no record of this node names (ADR-0016). It forgets what [`Self::lift`] forgot.
    pub fn lift_recorded(&mut self, net: IpNet, now_ms: u64) {
        let _ = self.lift_known(net, now_ms, true);
    }

    fn lift_known(&mut self, net: IpNet, now_ms: u64, recorded: bool) -> Result<Lifted, LiftError> {
        let net = canonical(net);
        let ids: Vec<ClaimId> = self
            .by_target
            .get(&net)
            .into_iter()
            .flatten()
            .cloned()
            .collect();
        // Lifts every decision about the target known now, enforced or not: a claim waiting
        // for a slot or a quorum must not re-block the target later.
        let mut liftable = Vec::new();
        let (mut has_static, mut blocked) = (false, false);
        for id in ids {
            let Some(h) = self.claims.get(&id) else {
                continue;
            };
            let effective = self.effective(&id, h, now_ms);
            if h.claim.kind == ClaimKind::Static {
                has_static |= effective;
            } else {
                blocked |= effective;
                liftable.push(id);
            }
        }
        if !blocked && !recorded {
            return Err(if has_static {
                LiftError::Static
            } else {
                LiftError::NotBlocked
            });
        }
        self.strikes.remove(&net);
        if let Some(list) = self.support.remove(&net) {
            self.support_reasons = self.support_reasons.saturating_sub(list.len());
        }
        let lifted = self.lift_ids(liftable, now_ms);
        self.settle(vec![net], now_ms);
        Ok(lifted)
    }

    /// Targets of the operator bans in force, sorted.
    pub fn operator_targets(&self, now_ms: u64) -> Vec<IpNet> {
        let mut out: Vec<IpNet> = self
            .claims
            .iter()
            .filter(|(id, h)| h.claim.kind == ClaimKind::Operator && self.effective(id, h, now_ms))
            .map(|(_, h)| h.net)
            .collect();
        out.sort();
        out.dedup();
        out
    }

    /// Lifts operator bans and detector claims at once; `--block` stays.
    pub fn flush_all(&mut self, now_ms: u64) -> (Vec<IpNet>, Lifted) {
        let ids: Vec<ClaimId> = self
            .claims
            .iter()
            .filter(|(_, h)| h.claim.kind != ClaimKind::Static)
            .map(|(id, _)| id.clone())
            .collect();
        let nets: Vec<IpNet> = ids
            .iter()
            .filter_map(|id| self.claims.get(id).map(|h| h.net))
            .collect();
        let blocked = self.wanted_of(nets.iter().copied(), now_ms);
        self.support.clear();
        self.support_reasons = 0;
        let lifted = self.lift_ids(ids, now_ms);
        (self.release(nets, &blocked, now_ms), lifted)
    }

    /// Operator flush: lifts every detector claim (any issuer); operator and `--block` stay.
    pub fn flush_detector(&mut self, now_ms: u64) -> (Vec<IpNet>, Lifted) {
        let ids: Vec<ClaimId> = self
            .claims
            .iter()
            .filter(|(_, h)| h.claim.kind == ClaimKind::Detector)
            .map(|(id, _)| id.clone())
            .collect();
        let nets: Vec<IpNet> = ids
            .iter()
            .filter_map(|id| self.claims.get(id).map(|h| h.net))
            .collect();
        let blocked = self.wanted_of(nets.iter().copied(), now_ms);
        self.support.clear();
        self.support_reasons = 0;
        let lifted = self.lift_ids(ids, now_ms);
        (self.release(nets, &blocked, now_ms), lifted)
    }

    /// Waiting claims of `issuers` take free slots, oldest first. Returns their targets, to settle.
    fn admit_waiting(&mut self, issuers: impl IntoIterator<Item = u64>, now_ms: u64) -> Vec<IpNet> {
        let mut touched = Vec::new();
        for issuer in issuers {
            let max = self.envelope(issuer).max_active;
            loop {
                if self.active_by_issuer.get(&issuer).copied().unwrap_or(0) >= max {
                    break;
                }
                let Some(id) = self.waiting.get_mut(&issuer).and_then(|q| q.pop_front()) else {
                    break;
                };
                // Enforcement starts now, so the local end is counted from now, but never past
                // a lease this claim already had (before a restart, R26-07).
                let cap = common::lease::cap(
                    now_ms,
                    ms(self.policy.max.min(self.envelope(issuer).max_ttl)),
                    self.lease_ends.get(&id).map(|(end, _)| *end),
                );
                if cap <= now_ms {
                    continue;
                }
                // A claim retracted or refused by the policy while it waited takes no slot.
                let cannot_count = self
                    .claims
                    .get(&id)
                    .is_some_and(|h| !h.allowed || self.retracted(&id, h));
                if cannot_count {
                    continue;
                }
                if let Some(h) = self.claims.get_mut(&id) {
                    if !h.in_quota && h.live(now_ms) {
                        h.in_quota = true;
                        h.until_ms = Some(common::lease::until(h.end_local, cap));
                        h.ended = false;
                        *self.active_by_issuer.entry(issuer).or_insert(0) += 1;
                        touched.push(h.net);
                        let expires = h.end_local;
                        self.record_lease(&id, cap, expires);
                    }
                }
            }
        }
        self.waiting.retain(|_, q| !q.is_empty());
        touched
    }

    /// What ticks do with claim `id` once its own end came (the slot, the entry, the counts), for a
    /// caller that cannot wait for one.
    fn forget_ended(&mut self, id: &ClaimId, now_ms: u64) {
        self.release_slot(id);
        let Some(h) = self.claims.get_mut(id) else {
            return;
        };
        h.ended = true;
        let net = h.net;
        // A failure is pending, and retried by the ticks.
        let _ = self.reconcile(net, now_ms);
        self.forget_held(id);
    }

    /// Ends what ran out, forgets what can no longer matter (claims past their global expiry and
    /// their retractions) and retries pending map operations. Returns targets no longer blocked.
    pub fn tick(&mut self, now_ms: u64) -> Vec<IpNet> {
        let mut refused = 0usize;
        let wall_ms = self.to_wall(now_ms);
        self.refused.retain(|_, ids| {
            ids.retain(|_, end| end.is_none_or(|e| e > wall_ms));
            refused = refused.saturating_add(ids.len());
            !ids.is_empty()
        });
        self.refused_count = refused;
        let mut reasons = 0usize;
        // A target that lost a reason may now only observe (ADR-0035): its entry is reconciled.
        let mut touched: Vec<IpNet> = Vec::new();
        self.support.retain(|net, list| {
            let before = list.len();
            list.retain(|s| s.until.is_none_or(|u| u > now_ms));
            if list.len() != before {
                touched.push(*net);
            }
            reasons = reasons.saturating_add(list.len());
            !list.is_empty()
        });
        self.support_reasons = reasons;
        self.dirty |= !touched.is_empty();
        // Claims whose local end came are handled once, not on every later tick (R26-06). A peer's
        // frees its slot, even while it lives elsewhere. One whose own end came leaves the counts now,
        // whenever its turn comes to be forgotten.
        let mut died: HashMap<u64, usize> = HashMap::new();
        for h in self.claims.values_mut().filter(|h| !h.dead()) {
            if !h.over(now_ms) {
                continue;
            }
            let died_now = !h.live(now_ms);
            if !h.ended {
                h.ended = true;
                touched.push(h.net);
            }
            if h.in_quota && h.claim.issuer != self.node_id {
                h.in_quota = false;
                if let Some(n) = self.active_by_issuer.get_mut(&h.claim.issuer) {
                    *n = n.saturating_sub(1);
                }
            }
            if died_now {
                h.bury();
                *died.entry(h.claim.issuer).or_insert(0) += 1;
            }
        }
        for (issuer, n) in died {
            self.dead += n;
            if issuer == self.node_id {
                self.dirty = true;
            }
            if let Some(known) = self.known_by_issuer.get_mut(&issuer) {
                *known = known.saturating_sub(n);
            }
        }
        self.known_by_issuer.retain(|_, known| *known > 0);
        self.forget_dead(MAX_TICK_FORGETS);
        let issuers: Vec<u64> = self.waiting.keys().copied().collect();
        touched.extend(self.admit_waiting(issuers, now_ms));
        // A forgotten record must not leave its target's kernel entry stale.
        let (claims, node, own_records) = (&self.claims, self.node_id, &mut self.own_records);
        let mut saved_forgotten = false;
        self.retractions.retain(|id, r| {
            // The same bound as a lease record (`lease_kept`): LEASE-C1.
            let keep = lease_kept(r.forget_ms, now_ms);
            if !keep {
                *own_records = own_records.saturating_sub(usize::from(r.own(node)));
                saved_forgotten |= r.own(node);
                if let Some(h) = claims.get(id) {
                    touched.push(h.net);
                }
            }
            keep
        });
        if saved_forgotten {
            self.dirty = true;
        }
        let before = self.lease_ends.len();
        self.lease_ends
            .retain(|_, (_, expires)| lease_kept(*expires, now_ms));
        if self.lease_ends.len() != before {
            self.dirty = true;
        }
        self.forget_old_events(now_ms);
        let before = self.strikes.len();
        self.strikes
            .retain(|_, s| age_ms(s.last, now_ms) <= ms(STRIKE_MEMORY));
        if self.strikes.len() != before {
            self.dirty = true;
        }
        while let Some(&(net, turn)) = self.strike_order.front() {
            if self.strikes.get(&net).map(|s| s.turn) == Some(turn) {
                break;
            }
            self.strike_order.pop_front();
        }
        self.settle_pacer.enqueue_sorted(touched);
        let batch = self.settle_pacer.drain_budget(MAX_TICK_SETTLES);
        let mut lifted = self.settle(batch, now_ms);
        // Retries, each once, in queue order, until MAX_RETRIES_PER_TICK fail. A freed map goes on
        // to take in what waits for it: at 256 a tick whatever came of them, a node whose table had
        // emptied enforced nothing while thousands of its live claims waited (run r13 of
        // 2026-12-15-mass-end-paced). A removal waits for room for its outcome.
        let (mut tried, mut failed) = (0usize, 0usize);
        for _ in 0..self.retry.len() {
            if tried >= MAX_TICK_SETTLES || failed >= MAX_RETRIES_PER_TICK {
                break;
            }
            let Some(net) = self.retry.pop_front() else {
                break;
            };
            // Settled since it was queued (its claims ended): no work, and not counted. 90 000 such
            // in a row took every try of 22 ticks while live claims waited behind them (run r16).
            if !self.pending.contains(&net) {
                self.queued.remove(&net);
                continue;
            }
            // Its claims ended and the pacer has yet to settle it: no work for the kernel, and not
            // counted. A thousand such a tick left a full table short for 5 s (run r17).
            if self.settle_pacer.holds(&net)
                && !self.applied.contains(&net)
                && !self.wanted(&net, now_ms)
            {
                self.queued.remove(&net);
                continue;
            }
            tried += 1;
            if lifted.len() >= MAX_OUTCOMES && self.applied.contains(&net) {
                self.retry.push_back(net); // a removal, with no room for its outcome this tick
                continue;
            }
            self.queued.remove(&net);
            lifted.extend(self.settle(vec![net], now_ms));
            failed += usize::from(self.pending.contains(&net));
        }
        self.withdraw_offers(now_ms);
        lifted
    }

    /// Blocks the kernel enforces (for metrics and Flowspec).
    #[cfg(test)]
    pub fn active(&self) -> usize {
        self.applied.len()
    }

    pub fn active_by_family(&self) -> (usize, usize) {
        self.applied.iter().fold((0, 0), |(v4, v6), n| match n {
            IpNet::V4(_) => (v4 + 1, v6),
            IpNet::V6(_) => (v4, v6 + 1),
        })
    }

    #[cfg_attr(not(test), allow(dead_code))]
    pub fn active_ips(&self) -> HashSet<IpNet> {
        self.applied.clone()
    }

    /// Targets whose kernel entry does not yet match the claims.
    pub fn pending(&self) -> usize {
        self.pending.len()
    }

    /// Targets queued by mass expiry waiting to be settled in subsequent ticks.
    pub fn settle_backlog(&self) -> usize {
        self.settle_pacer.len()
    }

    /// How long the oldest pending map operation has been failing.
    pub fn oldest_pending(&self, now_ms: u64) -> Duration {
        self.pending_since
            .values()
            .min()
            .map_or(Duration::ZERO, |since| {
                Duration::from_millis(now_ms.saturating_sub(*since))
            })
    }

    pub fn is_blocked(&self, net: IpNet) -> bool {
        self.applied.contains(&canonical(net))
    }

    /// Whether `net` is still blocked on this node, applied or meant to be: a kernel entry is
    /// in place (a failed delete leaves one), or an effective claim wants one (a failed write
    /// leaves none yet). Only when neither holds may an answer say the block is gone.
    pub fn still_blocks(&self, net: IpNet, now_ms: u64) -> bool {
        let net = canonical(net);
        self.applied.contains(&net) || self.wanted(&net, now_ms)
    }

    /// What this node sends a peer (R26-01): only its own live detector claims and its own
    /// retractions. A node speaks only for itself; other nodes' claims come from those nodes, so
    /// a relay cannot introduce claims (or quorum votes) in another node's name.
    pub fn snapshot(&self, now_ms: u64) -> (Vec<Claim>, Vec<ClaimId>) {
        let mut claims: Vec<(&ClaimId, &Claim)> = self
            .claims
            .iter()
            .filter(|(id, h)| h.claim.issuer == self.node_id && self.shared(id, h, now_ms))
            .map(|(id, h)| (id, &h.claim))
            .collect();
        claims.sort_by(|a, b| a.0.cmp(b.0));
        let mut retracted: Vec<ClaimId> = self
            .retractions
            .iter()
            .filter(|(_, r)| r.by_nodes.contains(&self.node_id))
            .map(|(id, _)| id.clone())
            .collect();
        retracted.sort();
        (
            claims.into_iter().map(|(_, c)| c.clone()).collect(),
            retracted,
        )
    }

    fn shared(&self, id: &ClaimId, h: &Held, now_ms: u64) -> bool {
        (self.share_own || h.claim.issuer != self.node_id)
            && h.claim.kind == ClaimKind::Detector
            // An own claim only observing sources ever held stays here (ADR-0035), as every own
            // claim of a node in observe does (ADR-0018). One offered before is shared until it
            // is taken back (`withdraw_offers`).
            && !(h.claim.issuer == self.node_id && self.withheld.contains(&h.net))
            && h.live(now_ms)
            && !self
                .retractions
                .get(id)
                .is_some_and(|r| r.by_nodes.contains(&h.claim.issuer))
    }

    /// Digest of `issuer`'s live, unretracted detector claims as this node knows them. A node
    /// sends the digest of its own claims; a peer whose view of them differs asks it for a
    /// snapshot. The node itself takes [`Self::digest_ids_of`] under the lock and hashes after.
    #[cfg_attr(
        not(test),
        allow(
            dead_code,
            reason = "the node hashes the ids off the table lock (RC-2)"
        )
    )]
    pub fn digest_of(&self, issuer: u64, now_ms: u64) -> String {
        digest_from(self.digest_ids_of(issuer, now_ms))
    }

    /// The ids `digest_of` hashes, unsorted: the part that needs the table (RC-2). A peer's
    /// digest takes these under the lock and leaves sorting and hashing to [`digest_from`]; the
    /// peer's messages are applied in order, so nothing it sent changes the view meanwhile.
    ///
    /// A peer's claims this node refused for want of room count too, while that peer still has
    /// no room here: the view is of what the peer said, not of what this node could keep, so a
    /// full share does not make every digest ask for a snapshot that cannot change it. Once room
    /// frees they do not count, the digests differ, and the snapshot then asked for fills it.
    pub fn digest_ids_of(&self, issuer: u64, now_ms: u64) -> Vec<ClaimId> {
        let held = self
            .claims
            .iter()
            .filter(|(id, h)| h.claim.issuer == issuer && self.shared(id, h, now_ms))
            .map(|(id, _)| id.clone());
        // This node's own claims are never refused here (`adopt`), so it always has "room".
        let Some(refused) = self
            .refused
            .get(&issuer)
            .filter(|_| self.no_room_for(issuer).is_some())
        else {
            return held.collect();
        };
        // A retraction by the issuer forgets its refused claim (`retract`), and a claim taken
        // back before it arrived is never refused (`adopt` answers it from the record).
        let wall_ms = self.to_wall(now_ms);
        let refused = refused
            .iter()
            .filter(|(_, end)| end.is_none_or(|e| e > wall_ms))
            .map(|(id, _)| id.clone());
        held.chain(refused).collect()
    }

    /// This node's own settled digest, and its clock when taken (`MeshCommand::SettledDigest`):
    /// [`Self::digest`] over the claims that end more than DIGEST_MARGIN_MS later.
    pub fn settled_digest(&self, now_ms: u64) -> (u64, String) {
        let at_ms = self.to_wall(now_ms);
        let ids = self
            .claims
            .iter()
            .filter(|(id, h)| {
                h.claim.issuer == self.node_id
                    && settled(h.claim.expires_ms, at_ms)
                    && self.shared(id, h, now_ms)
            })
            .map(|(id, _)| id)
            .collect();
        (at_ms, digest_of_refs(ids))
    }

    /// The ids `issuer`'s settled digest taken at `at_ms` (its own clock) names if this node sees
    /// that issuer as it sees itself. Ends are compared as signed, not on this node's clock.
    /// Claims refused for want of room count as in [`Self::digest_ids_of`].
    pub fn settled_ids_of(&self, issuer: u64, at_ms: u64, now_ms: u64) -> Vec<ClaimId> {
        let held = self
            .claims
            .iter()
            .filter(|(id, h)| {
                h.claim.issuer == issuer
                    && settled(h.claim.expires_ms, at_ms)
                    && self.shared(id, h, now_ms)
            })
            .map(|(id, _)| id.clone());
        let Some(refused) = self
            .refused
            .get(&issuer)
            .filter(|_| self.no_room_for(issuer).is_some())
        else {
            return held.collect();
        };
        let refused = refused
            .iter()
            .filter(|(_, end)| settled(**end, at_ms))
            .map(|(id, _)| id.clone());
        held.chain(refused).collect()
    }

    /// Digest of this node's own shared claims, as [`digest_from`] hashes them, over borrowed
    /// ids: the tick takes it under the table lock (RC-2 finding 4, 2026-12-04). A digest
    /// names the claims as of its place among this node's live claims and retractions; hashed
    /// after the lock, claims changed meanwhile were sent before it, the peer's view differed
    /// from it, and the peer asked for a whole table (r12 to r15 of the measurement
    /// 2026-12-04-resend-behind-live). Own claims are never refused here, so these are the ids
    /// [`Self::digest_ids_of`] takes for this node. Not `cfg(test)`: pinned witnesses reach it.
    pub fn digest(&self, now_ms: u64) -> String {
        let ids = self
            .claims
            .iter()
            .filter(|(id, h)| h.claim.issuer == self.node_id && self.shared(id, h, now_ms))
            .map(|(id, _)| id)
            .collect();
        digest_of_refs(ids)
    }

    /// Whether the durable part changed since the last [`Self::take_persisted`].
    pub fn dirty(&self) -> bool {
        self.dirty
    }

    /// Before a stopping node's last write: what is remembered for a time counts as changed, so
    /// the file says how long it has left now and not at the last change, hours ago perhaps. A
    /// clock that reads early at the next start (no RTC, ADR-0017) has only that to go by. A table
    /// that remembers nothing writes nothing: a file kept aside unread is not papered over.
    pub fn renew_times(&mut self) {
        if !(self.events.is_empty() && self.strikes.is_empty() && self.support.is_empty()) {
            self.dirty = true;
        }
    }

    /// The durable part in the order the state file keeps it. The node itself takes it unsorted
    /// ([`Self::take_persisted_unsorted`]) and lets the writer sort. Not `cfg(test)`: pinned
    /// witnesses reach it, and a test item they reach is part of their pins.
    #[cfg_attr(
        not(test),
        allow(dead_code, reason = "the node takes the unsorted part")
    )]
    pub fn take_persisted(&mut self, now_ms: u64) -> Persisted {
        let mut state = self.take_persisted_unsorted(now_ms);
        state.sort();
        state
    }

    /// The durable part as `submit_state` takes it under the table lock, every list left for the
    /// writer to sort ([`Persisted::sort`]), off the lock (ADR-0031, RC-2).
    pub fn take_persisted_unsorted(&mut self, now_ms: u64) -> Persisted {
        self.dirty = false;
        let claims: Vec<Claim> = self
            .claims
            .values()
            .filter(|h| {
                h.claim.issuer == self.node_id
                    && h.claim.kind != ClaimKind::Static
                    && h.live(now_ms)
            })
            .map(|h| h.claim.clone())
            .collect();
        let mut operator_lifts = Vec::new();
        let mut retracted = Vec::new();
        for (id, r) in &self.retractions {
            let forget = r.forget_ms.map(|f| self.to_wall(f));
            if r.operator {
                operator_lifts.push((id.clone(), forget));
            }
            if r.by_nodes.contains(&self.node_id) {
                retracted.push((id.clone(), forget));
            }
        }
        let peer_ends: Vec<(ClaimId, u64, Option<u64>)> = self
            .lease_ends
            .iter()
            .filter(|(_, (_, expires))| lease_kept(*expires, now_ms))
            .map(|(id, (end, expires))| {
                (
                    id.clone(),
                    self.to_wall(*end),
                    expires.map(|e| self.to_wall(e)),
                )
            })
            .collect();
        // What is written is at most the memory's 24 h old, so the shift leaves none below zero.
        let wall_now = self.to_wall(now_ms);
        let past_shift_ms = ms(STRIKE_MEMORY.max(EVENT_MEMORY)).saturating_sub(wall_now);
        let written = |then: Past| {
            let age = age_ms(then, now_ms);
            wall_now.saturating_add(past_shift_ms).saturating_sub(age)
        };
        let events = self
            .event_order
            .iter()
            .filter(|(key, seen)| self.events.get(key) == Some(seen))
            .filter(|(_, seen)| age_ms(*seen, now_ms) <= ms(EVENT_MEMORY))
            .map(|(key, seen)| (crate::p2p::to_hex(key), written(*seen)))
            .collect();
        let mut support: Vec<(String, SavedReasons)> = Vec::new();
        let mut support_sources: Vec<(String, Vec<u8>)> = Vec::new();
        for (net, list) in &self.support {
            let live: Vec<&Support> = list
                .iter()
                .filter(|s| s.until.is_none_or(|u| u > now_ms))
                .collect();
            if live.is_empty() {
                continue;
            }
            let target = show(net);
            // ADR-0035: the source of each reason, only for a target with a told-apart one.
            if live.iter().any(|s| s.source != DEFAULT_SOURCE) {
                support_sources.push((target.clone(), live.iter().map(|s| s.source).collect()));
            }
            let reasons = live
                .iter()
                .map(|s| {
                    (
                        s.event.map(|k| crate::p2p::to_hex(&k)),
                        s.until.map(|u| self.to_wall(u)),
                    )
                })
                .collect();
            support.push((target, reasons));
        }
        let mut strikes = Vec::with_capacity(self.strikes.len());
        let mut strike_turns = Vec::with_capacity(self.strikes.len());
        for (net, s) in &self.strikes {
            if age_ms(s.last, now_ms) <= ms(STRIKE_MEMORY) {
                strikes.push((SavedNet(*net), s.count, written(s.last)));
                strike_turns.push(s.turn);
            }
        }
        Persisted {
            schema: STATE_SCHEMA,
            claims,
            operator_lifts,
            retracted,
            peer_ends,
            events,
            support,
            sources: self.sources.iter().map(|(name, _)| name.clone()).collect(),
            support_sources,
            withheld: self.withheld.iter().map(show).collect(),
            strikes,
            strike_turns,
            saved_ms: Some(wall_now),
            past_shift_ms,
            mesh_floors: Vec::new(),
        }
    }

    /// Restores this node's decisions after a restart. `allowed` re-checks each target against
    /// the current never-block policy (it may have changed). Returns (restored, refused).
    /// What was over by now is left out, and the table is marked changed so that it leaves the
    /// file too: the next start may be by an earlier clock, which would take it back.
    pub fn restore(
        &mut self,
        state: Persisted,
        allowed: impl Fn(IpNet) -> bool,
        now_ms: u64,
    ) -> (usize, usize) {
        // What an end had left when the file was written, measured on one clock, bounds what
        // it has left now: a wall clock that reads early at the restart (no RTC, ADR-0017)
        // would otherwise hold a restored block past its signed end by the clock's error.
        // A clock that is right gives the signed end; the cost is at most the downtime.
        let saved = state.saved_ms;
        let restored_end = |table: &Self, wall_end: u64| {
            let local = table.to_local(wall_end);
            match saved {
                Some(at) => local.min(now_ms.saturating_add(wall_end.saturating_sub(at))),
                None => local,
            }
        };
        // A past time is at least as long ago as it was at the write, for the same reason: what
        // was over of an event's or a strike's 24 h stays over.
        let shift = state.past_shift_ms;
        let wall_now = self.to_wall(now_ms);
        let restored_past = |written: u64| {
            let age_at = |wall: u64| wall.saturating_add(shift).saturating_sub(written);
            let age = saved.map_or(0, age_at).max(age_at(wall_now));
            past(now_ms).saturating_sub(past(age))
        };
        let mut events: Vec<([u8; 16], Past)> = state
            .events
            .iter()
            .filter_map(|(hex, seen)| {
                let bytes = crate::p2p::from_hex(hex).ok()?;
                Some((
                    <[u8; 16]>::try_from(bytes.as_slice()).ok()?,
                    restored_past(*seen),
                ))
            })
            .collect();
        let read = events.len();
        events.retain(|(_, seen)| age_ms(*seen, now_ms) <= ms(EVENT_MEMORY));
        let mut over = events.len() != read;
        events.sort_by_key(|(_, seen)| *seen);
        let skip = events.len().saturating_sub(MAX_EVENTS);
        // The runtime bound holds from the first moment: the oldest are dropped, as
        // `record_event` would have done.
        let mut dropped = Dropped {
            events: skip,
            ..Dropped::default()
        };
        for (key, seen) in events.into_iter().skip(skip) {
            self.events.insert(key, seen);
            self.event_order.push_back((key, seen));
        }
        // In the file's order, least recently struck first, so the same target is the next to be
        // forgotten.
        for &(net, count, wall) in &state.strikes {
            let last = restored_past(wall);
            if age_ms(last, now_ms) > ms(STRIKE_MEMORY) {
                over = true;
                continue;
            }
            self.remember_strikes(net.0, count, last);
        }
        // ADR-0035: a saved source index names a saved source; it takes this table's index for
        // that name (DEFAULT_SOURCE past MAX_SOURCE_NAMES, or for an index naming nothing).
        let saved_index: Vec<u8> = state
            .sources
            .iter()
            .take(MAX_SOURCE_NAMES)
            .map(|name| self.source_index(name))
            .collect();
        let mut sources_of: HashMap<String, Vec<u8>> = state.support_sources.into_iter().collect();
        for (target, reasons) in state.support {
            let Some(net) = parse_target(&target) else {
                continue;
            };
            let sources = sources_of.remove(&target).unwrap_or_default();
            for (position, (event, until)) in reasons.into_iter().enumerate() {
                let source = sources
                    .get(position)
                    .and_then(|i| saved_index.get(usize::from(*i)))
                    .copied()
                    .unwrap_or(DEFAULT_SOURCE);
                let event = match event.map(|hex| crate::p2p::from_hex(&hex)) {
                    None => None,
                    Some(Ok(bytes)) => match <[u8; 16]>::try_from(bytes.as_slice()) {
                        Ok(key) => Some(key),
                        Err(_) => continue,
                    },
                    Some(Err(_)) => continue,
                };
                let until = until.map(|u| restored_end(self, u));
                if until.is_none_or(|u| u > now_ms) {
                    let net = canonical(net);
                    // `note_support` refuses a new target past MAX_SUPPORT_TARGETS or once
                    // MAX_SUPPORT_REASONS are taken; counted here so the loss is visible. Such a
                    // block holds, but cannot be retracted.
                    if self.support_refuses(&net) {
                        dropped.support += 1;
                        continue;
                    }
                    self.note_support_from(net, event, until, source);
                } else {
                    over = true;
                }
            }
        }
        self.lease_room.clear();
        for (id, end, expires) in state.peer_ends {
            let (end, expires) = (
                restored_end(self, end),
                expires.map(|e| restored_end(self, e)),
            );
            if !lease_kept(expires, now_ms) {
                over = true;
            } else if self.lease_ends.len() < MAX_KNOWN_CLAIMS {
                self.lease_ends.insert(id, (end, expires));
            }
        }
        // Retraction records share MAX_KNOWN_CLAIMS as at runtime (`retract`, `adopt`). Operator
        // lifts come first: they are local only, no peer can resend them. A record that merges
        // into one already restored takes no new room.
        for (id, forget_ms) in state.operator_lifts {
            if !self.retractions.contains_key(&id) && self.retractions_full() {
                dropped.retractions += 1;
                continue;
            }
            let forget_ms = forget_ms.map(|f| self.to_local(f));
            self.record_retraction(&id, |r| {
                r.operator = true;
                r.forget_ms = forget_ms;
            });
        }
        for (id, forget_ms) in state.retracted {
            if !self.retractions.contains_key(&id) && self.retractions_full() {
                dropped.retractions += 1;
                continue;
            }
            let forget_ms = forget_ms.map(|f| self.to_local(f));
            let node = self.node_id;
            self.record_retraction(&id, |r| {
                if !r.by_nodes.contains(&node) {
                    r.by_nodes.push(node);
                }
                r.forget_ms = forget_ms;
            });
        }
        let (mut restored, mut refused) = (0, 0);
        let mut nets = Vec::new();
        for claim in state.claims {
            let Some(net) = claim.net() else {
                refused += 1;
                continue;
            };
            // Nor longer than its whole length: a board that starts at 1970 every time writes
            // that the claim has decades left, and would believe it at the next start. A second of
            // allowance, since `issue_own` may date a claim some milliseconds ahead. A file
            // without a write time is restored by its signed ends alone.
            let end = claim.expires_ms.map(|e| {
                let whole = e.saturating_sub(claim.issued_ms).saturating_add(1_000);
                let most = saved.map_or(u64::MAX, |_| now_ms.saturating_add(whole));
                restored_end(self, e).min(most)
            });
            let ended = end.is_some_and(|e| e <= now_ms);
            if claim.issuer != self.node_id || claim.kind == ClaimKind::Static || ended {
                over |= ended;
                refused += 1;
                continue;
            }
            // A file written before retracted claims were forgotten may still list one; its
            // restored record answers for it, as at runtime (`forget_retracted`).
            if self.retracted_by_issuer(&claim.id(), self.node_id) {
                continue;
            }
            // MAX_KNOWN_CLAIMS bounds the claims as at runtime (`add_claim` refuses past it).
            if !self.claims.contains_key(&claim.id()) && self.claims.len() >= MAX_KNOWN_CLAIMS {
                refused += 1;
                dropped.claims += 1;
                continue;
            }
            let ok = allowed(net);
            if !ok {
                refused += 1;
            } else {
                restored += 1;
            }
            let id = claim.id();
            self.insert_held(
                id,
                Held {
                    until_ms: end,
                    end_local: end,
                    claim,
                    net,
                    allowed: ok,
                    in_quota: true,
                    ended: false,
                },
            );
            nets.push(net);
        }
        for net in state.withheld.iter().filter_map(|t| parse_target(t)) {
            let net = canonical(net);
            if self.by_target.contains_key(&net) {
                self.withheld.insert(net);
            }
        }
        dropped.log();
        self.restore_dropped = dropped;
        self.dirty |= over;
        self.settle(nets, now_ms);
        (restored, refused)
    }
}

/// Share of a blocklist map in use at which the operator is warned.
pub const WATERMARK: f64 = 0.8;

/// Tracks whether each family is above the watermark, reporting only crossings.
#[derive(Default)]
pub struct Watermark {
    above: [bool; 2],
}

impl Watermark {
    /// Returns a message when a family crosses the watermark in either direction.
    pub fn update(&mut self, (v4, v6): (usize, usize), capacity: usize) -> Vec<String> {
        let mut messages = Vec::new();
        let families = [("IPv4", v4), ("IPv6", v6)];
        for ((name, used), was_above) in families.into_iter().zip(self.above.iter_mut()) {
            let above = used as f64 >= capacity as f64 * WATERMARK;
            if above != *was_above {
                *was_above = above;
                messages.push(if above {
                    format!(
                        "{} blocklist is {}/{} full; new blocks will fail at capacity",
                        name, used, capacity
                    )
                } else {
                    format!(
                        "{} blocklist back below {:.0}% ({}/{})",
                        name,
                        WATERMARK * 100.0,
                        used,
                        capacity
                    )
                });
            }
        }
        messages
    }
}

/// The kernel side of the table: one entry per blocked network.
pub trait Blocklist: Send + 'static {
    fn add(&mut self, net: IpNet) -> Result<(), MapError>;
    /// Adds the entry for `net`, observing (ADR-0035) or dropping. A list that cannot tell the
    /// two apart adds a dropping entry.
    fn add_observing(&mut self, net: IpNet, observe: bool) -> Result<(), MapError> {
        let _ = observe;
        self.add(net)
    }
    /// Turns the entry for `net` to observing or dropping in place, keeping its counter.
    fn set_observing(&mut self, net: IpNet, observe: bool) -> Result<(), MapError> {
        let _ = (net, observe);
        Ok(())
    }
    fn delete(&mut self, net: IpNet) -> Result<(), MapError>;
    /// Packets the entry for `net` has dropped so far (the XDP program counts them in the
    /// entry's value); `None` if it cannot be read.
    fn hits(&self, net: IpNet) -> Option<u64>;
}

/// The XDP program's LPM tries and their per-CPU drop counters. Each entry's value is its
/// counter slot; slots are handed out here and zeroed before reuse.
pub struct KernelBlocklist {
    v4: LpmTrie<MapData, [u8; 4], u32>,
    v6: LpmTrie<MapData, [u8; 16], u32>,
    hits: PerCpuArray<MapData, u64>,
    cpus: usize,
    free_slots: Vec<u32>,
    slot_of: HashMap<IpNet, u32>,
}

impl KernelBlocklist {
    pub fn new(
        v4: LpmTrie<MapData, [u8; 4], u32>,
        v6: LpmTrie<MapData, [u8; 16], u32>,
        hits: PerCpuArray<MapData, u64>,
        cpus: usize,
    ) -> Self {
        Self {
            v4,
            v6,
            hits,
            cpus,
            free_slots: (0..common::BLOCK_HIT_SLOTS).rev().collect(),
            slot_of: HashMap::new(),
        }
    }

    fn zero(&mut self, slot: u32) -> Result<(), MapError> {
        // Only an empty vector is refused, and `cpus` (the kernel's possible CPUs) is never 0.
        let zeros =
            PerCpuValues::try_from(vec![0u64; self.cpus]).map_err(|_| MapError::OutOfBounds {
                index: slot,
                max_entries: common::BLOCK_HIT_SLOTS,
            })?;
        self.hits.set(slot, zeros, 0)
    }
}

impl KernelBlocklist {
    /// Writes the entry's value: its counter slot, with OBSERVE_ENTRY when it only observes.
    fn write(&mut self, net: IpNet, slot: u32, observe: bool) -> Result<(), MapError> {
        let value = if observe {
            slot | common::OBSERVE_ENTRY
        } else {
            slot
        };
        match net {
            IpNet::V4(n) => self.v4.insert(
                &Key::new(n.prefix_len() as u32, n.network().octets()),
                value,
                0,
            ),
            IpNet::V6(n) => self.v6.insert(
                &Key::new(n.prefix_len() as u32, n.network().octets()),
                value,
                0,
            ),
        }
    }
}

impl Blocklist for KernelBlocklist {
    fn add(&mut self, net: IpNet) -> Result<(), MapError> {
        self.add_observing(net, false)
    }

    fn set_observing(&mut self, net: IpNet, observe: bool) -> Result<(), MapError> {
        let slot = *self.slot_of.get(&net).ok_or(MapError::KeyNotFound)?;
        self.write(net, slot, observe)
    }

    fn add_observing(&mut self, net: IpNet, observe: bool) -> Result<(), MapError> {
        let slot = match self.slot_of.get(&net) {
            Some(slot) => *slot,
            None => self.free_slots.pop().ok_or(MapError::OutOfBounds {
                index: common::BLOCK_HIT_SLOTS,
                max_entries: common::BLOCK_HIT_SLOTS,
            })?,
        };
        let result = self
            .zero(slot)
            .and_then(|()| self.write(net, slot, observe));
        match result {
            Ok(()) => {
                self.slot_of.insert(net, slot);
                Ok(())
            }
            Err(e) => {
                if self.slot_of.get(&net) != Some(&slot) {
                    self.free_slots.push(slot);
                }
                Err(e)
            }
        }
    }

    fn delete(&mut self, net: IpNet) -> Result<(), MapError> {
        let result = match net {
            IpNet::V4(n) => self
                .v4
                .remove(&Key::new(n.prefix_len() as u32, n.network().octets())),
            IpNet::V6(n) => self
                .v6
                .remove(&Key::new(n.prefix_len() as u32, n.network().octets())),
        };
        // The slot is free once the entry is gone (a packet in flight may still count into it;
        // it is zeroed before reuse).
        if matches!(result, Ok(()) | Err(MapError::KeyNotFound)) {
            if let Some(slot) = self.slot_of.remove(&net) {
                self.free_slots.push(slot);
            }
        }
        result
    }

    fn hits(&self, net: IpNet) -> Option<u64> {
        let slot = self.slot_of.get(&net)?;
        let per_cpu = self.hits.get(slot, 0).ok()?;
        Some(per_cpu.iter().fold(0u64, |sum, v| sum.saturating_add(*v)))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::HashSet;

    const POLICY: TtlPolicy = TtlPolicy {
        base: Duration::from_secs(60),
        max: Duration::from_secs(600),
    };
    const T0: u64 = 1_000_000_000;
    const S: u64 = 1000;

    fn ip(s: &str) -> IpNet {
        parse_target(s).unwrap()
    }

    /// A kernel map stand-in with a fixed capacity and injectable delete failures.
    struct FakeLists {
        nets: HashSet<IpNet>,
        capacity: usize,
        fail_delete: bool,
        deletes: usize,
        /// Packets "dropped" per entry, set by tests.
        hits: HashMap<IpNet, u64>,
    }

    impl Blocklist for FakeLists {
        fn add(&mut self, net: IpNet) -> Result<(), MapError> {
            if !self.nets.contains(&net) && self.nets.len() >= self.capacity {
                return Err(MapError::OutOfBounds {
                    index: self.nets.len() as u32,
                    max_entries: self.capacity as u32,
                });
            }
            self.nets.insert(net);
            Ok(())
        }

        fn delete(&mut self, net: IpNet) -> Result<(), MapError> {
            self.deletes += 1;
            if self.fail_delete {
                return Err(MapError::ElementNotFound);
            }
            if self.nets.remove(&net) {
                Ok(())
            } else {
                Err(MapError::KeyNotFound)
            }
        }

        fn hits(&self, net: IpNet) -> Option<u64> {
            self.nets
                .contains(&net)
                .then(|| self.hits.get(&net).copied().unwrap_or(0))
        }
    }

    fn table(node: u64, capacity: usize) -> BlockTable<FakeLists> {
        BlockTable::with_lists(
            FakeLists {
                nets: HashSet::new(),
                capacity,
                fail_delete: false,
                deletes: 0,
                hits: HashMap::new(),
            },
            POLICY,
            node,
        )
    }

    fn detect(t: &mut BlockTable<FakeLists>, target: &str, now: u64) -> Claim {
        t.add_local(ip(target), ClaimKind::Detector, "test", now)
            .unwrap()
            .claim
    }

    /// What the node does for `SIGNAL#<id>[;ttl=]` under the table lock (ADR-0009, ADR-0019).
    fn signal(
        t: &mut BlockTable<FakeLists>,
        source: &str,
        id: &str,
        target: &str,
        now: u64,
        ttl_secs: Option<u64>,
    ) -> Option<Added> {
        match t.detect(
            ip(target),
            "test",
            now,
            Some((source, id)),
            ttl_secs.map(Duration::from_secs),
        ) {
            Detected::Duplicate => None,
            Detected::Added(added) => Some(added),
            Detected::Refused(why) => panic!("refused: {}", why),
        }
    }

    fn lifted(out: &DetectorRetraction) -> bool {
        matches!(out, DetectorRetraction::Lifted { reissued: None, .. })
    }

    fn fill_retraction_memory(t: &mut BlockTable<FakeLists>, free: usize) {
        for i in 0..MAX_KNOWN_CLAIMS - free - t.retractions.len() {
            t.retractions.insert(
                format!("flood-{i}"),
                Retraction {
                    operator: false,
                    by_nodes: vec![2],
                    forget_ms: Some(T0 + 600 * S),
                },
            );
        }
    }

    /// A peer's retractions stop at MAX_PEER_RETRACTIONS, so this node's own detector can still
    /// take back its claims (the run of 2026-12-07: both nodes' churn filled the records and every
    /// own retraction was refused).
    #[test]
    fn a_peers_retractions_leave_room_for_this_nodes_own() {
        let mut t = table(1, 64);
        signal(&mut t, "crowdsec", "17", "203.0.113.9", T0, None).unwrap();
        fill_retraction_memory(&mut t, OWN_RESERVE);
        assert_eq!(t.retractions.len(), MAX_PEER_RETRACTIONS);
        t.retract(2, &["never-sent".to_string()], T0 + S);
        assert_eq!(
            t.retractions.len(),
            MAX_PEER_RETRACTIONS,
            "a peer's record took this node's reserved room"
        );
        assert_eq!(t.peer_retraction_overflow(), [0, 1]);
        assert!(lifted(&t.retract_detection(
            "crowdsec",
            "17",
            ip("203.0.113.9"),
            T0 + 2 * S
        )));
        assert!(!t.is_blocked(ip("203.0.113.9")));
    }

    /// Records are bounded in number, so what one record keeps must be bounded too: a peer that
    /// takes back ids of 100 KiB would otherwise fill this node's memory long before the bound.
    #[test]
    fn a_peers_overlong_retraction_ids_are_not_kept() {
        let mut t = table(1, 64);
        let c = peer_claim(2, "203.0.113.9", T0);
        assert_eq!(c.id().len(), CLAIM_ID_BYTES);
        let long = "f".repeat(CLAIM_ID_BYTES + 1);
        let full = "f".repeat(CLAIM_ID_BYTES);
        t.adopt(c.clone(), true, T0);
        t.retract(2, &[long, c.id(), full.clone()], T0 + S);
        let mut kept: Vec<_> = t.retractions.keys().cloned().collect();
        kept.sort();
        let mut want = vec![c.id(), full];
        want.sort();
        assert_eq!(kept, want, "the ids beside the long one are taken");
        assert!(!t.is_blocked(ip("203.0.113.9")));
        assert_eq!(t.peer_retraction_overflow(), [0, 1]);
    }

    /// However many retractions a peer sends first, this node's own are refused only once its own
    /// records fill the reserve: the last one that fits is taken, the next is refused.
    #[test]
    fn own_retractions_are_refused_only_past_the_reserve() {
        let mut t = table(1, 64);
        for (key, at) in [("17", "203.0.113.9"), ("18", "203.0.113.10")] {
            signal(&mut t, "crowdsec", key, at, T0, None).unwrap();
        }
        let ids = |who: &str, n: usize| -> Vec<ClaimId> {
            (0..n).map(|i| format!("{who}-{i}")).collect()
        };
        t.retract(2, &ids("peer", MAX_KNOWN_CLAIMS), T0 + S);
        t.retract(1, &ids("own", OWN_RESERVE - 1), T0 + S);
        assert_eq!(t.retractions.len(), MAX_KNOWN_CLAIMS - 1);
        let last = t.retract_detection("crowdsec", "17", ip("203.0.113.9"), T0 + 2 * S);
        assert!(lifted(&last), "refused below the reserve");
        let past = t.retract_detection("crowdsec", "18", ip("203.0.113.10"), T0 + 2 * S);
        assert_eq!(past.label(), "refused");
        assert!(t.is_blocked(ip("203.0.113.10")));
        assert_eq!(
            t.retraction_records_by_scope(),
            (OWN_RESERVE, MAX_PEER_RETRACTIONS)
        );
        assert_eq!(t.retractions_refused_below_reserve(), 0);
    }

    /// Retractions of one id from several nodes share a record: each sender once, at most
    /// MAX_RETRACTORS of them, kept to the latest end named, and for good once one had no end.
    #[test]
    fn retractions_of_one_id_merge_into_one_record() {
        let mut t = table(1, 64);
        let id = "never-seen".to_string();
        let ids = [id.clone()];
        let max = ms(t.policy.max);
        t.retract(2, &ids, T0);
        t.retract(2, &ids, T0 + 5 * S);
        assert_eq!(t.retractions[&id].by_nodes, vec![2], "a sender counts once");
        assert_eq!(t.retractions[&id].forget_ms, Some(T0 + 5 * S + max));
        t.retract(2, &ids, T0 + S);
        assert_eq!(
            t.retractions[&id].forget_ms,
            Some(T0 + 5 * S + max),
            "the later end is kept"
        );
        for node in 3..10 {
            t.retract(node, &ids, T0);
        }
        assert_eq!(t.retractions[&id].by_nodes, vec![2, 3, 4, 5]);
        assert_eq!(MAX_RETRACTORS, 4);
        t.retractions.get_mut(&id).unwrap().forget_ms = None;
        t.retract(2, &ids, T0 + 9 * S);
        assert_eq!(t.retractions[&id].forget_ms, None, "kept for good");
    }

    /// An operator's lift of a peer's claim is this node's own record, but not a retraction in
    /// this node's name: only its own detector's claims are taken back for the mesh.
    #[test]
    fn a_lifted_peer_claim_is_not_retracted_in_this_nodes_name() {
        let mut t = table(1, 64);
        let peers = peer_claim(2, "203.0.113.9", T0);
        t.adopt(peers.clone(), true, T0);
        signal(&mut t, "crowdsec", "17", "203.0.113.10", T0, None).unwrap();
        let of_peer = t.lift(ip("203.0.113.9"), T0 + S).unwrap();
        assert!(of_peer.retracted.is_empty());
        let r = &t.retractions[&peers.id()];
        assert_eq!((r.operator, r.by_nodes.as_slice()), (true, &[][..]));
        let own = t.lift(ip("203.0.113.10"), T0 + S).unwrap();
        assert_eq!(own.retracted.len(), 1);
        let r = &t.retractions[&own.retracted[0]];
        assert_eq!((r.operator, r.by_nodes.as_slice()), (true, &[1][..]));
    }

    /// A refusal while this node's own records still fit its reserve is counted: the records of
    /// peers are put there past their bound, as no call does.
    #[test]
    fn an_own_retraction_refused_below_the_reserve_is_counted() {
        let mut t = table(1, 64);
        signal(&mut t, "crowdsec", "17", "203.0.113.9", T0, None).unwrap();
        fill_retraction_memory(&mut t, 0);
        let refused = |t: &mut BlockTable<FakeLists>| {
            let at = ip("203.0.113.9");
            let out = t.retract_detection("crowdsec", "17", at, T0 + S);
            (out.label(), t.retractions_refused_below_reserve())
        };
        t.own_records = OWN_RESERVE - 1; // with the one it needs, exactly the reserve
        assert_eq!(refused(&mut t), ("refused", 1));
        t.own_records = OWN_RESERVE;
        assert_eq!(refused(&mut t), ("refused", 1));
    }

    /// With no room for its record, a peer's retraction of a claim it holds here still lifts it:
    /// kept, it would block until its end what its issuer took back. No record answers a later
    /// copy, as after FORGET_GRACE.
    #[test]
    fn a_peers_retraction_of_a_held_claim_lifts_it_with_the_records_full() {
        let mut t = table(1, 64);
        let target = ip("203.0.113.126");
        let c = peer_claim(2, "203.0.113.126", T0);
        assert_eq!(t.adopt(c.clone(), true, T0), Adoption::Enforced);
        fill_retraction_memory(&mut t, 0);
        t.retract(2, &[c.id()], T0 + S);
        assert!(
            !t.is_blocked(target),
            "a claim its issuer took back still blocks"
        );
        assert!(!t.claims.contains_key(&c.id()));
        assert_eq!(t.retractions.len(), MAX_KNOWN_CLAIMS);
        assert_eq!(t.peer_retraction_overflow(), [1, 0]);
    }

    #[test]
    fn retraction_admission_reserves_every_needed_record() {
        let mut t = table(1, 64);
        signal(&mut t, "crowdsec", "17", "203.0.113.9", T0, None).unwrap();
        // More than one own claim can be restored for a target. Both need tombstones.
        t.issue_own(
            ip("203.0.113.9"),
            ClaimKind::Detector,
            "second",
            T0,
            Some(T0 + 60 * S),
        );
        fill_retraction_memory(&mut t, 1);
        let before = t.take_persisted(T0 + S);
        assert_eq!(
            t.retract_detection("crowdsec", "17", ip("203.0.113.9"), T0 + S)
                .label(),
            "refused"
        );
        assert_eq!(t.take_persisted(T0 + S), before);
        t.retractions.remove("flood-0");
        let out = t.retract_detection("crowdsec", "17", ip("203.0.113.9"), T0 + 2 * S);
        let DetectorRetraction::Lifted { retracted, .. } = out else {
            panic!("expected lift");
        };
        assert_eq!(retracted.len(), 2);
        assert_eq!(t.retractions.len(), MAX_KNOWN_CLAIMS);
        assert!(!t.is_blocked(ip("203.0.113.9")));
    }

    #[test]
    fn an_existing_record_can_accept_its_owner_at_the_global_capacity() {
        let mut t = table(1, 64);
        let claim = signal(&mut t, "crowdsec", "17", "203.0.113.9", T0, None)
            .unwrap()
            .claim;
        t.retractions.insert(
            claim.id(),
            Retraction {
                operator: false,
                by_nodes: vec![2],
                forget_ms: claim.expires_ms,
            },
        );
        fill_retraction_memory(&mut t, 0);
        assert!(lifted(&t.retract_detection(
            "crowdsec",
            "17",
            ip("203.0.113.9"),
            T0 + S
        )));
        assert_eq!(t.retractions.len(), MAX_KNOWN_CLAIMS);
        assert!(t.retractions[&claim.id()].by_nodes.contains(&1));
        assert!(!t.is_blocked(ip("203.0.113.9")));
    }

    #[test]
    fn a_full_retractor_set_preserves_support_until_its_owner_fits() {
        let mut t = table(1, 64);
        let claim = signal(&mut t, "crowdsec", "17", "203.0.113.9", T0, None)
            .unwrap()
            .claim;
        t.retractions.insert(
            claim.id(),
            Retraction {
                operator: false,
                by_nodes: vec![2, 3, 4, 5],
                forget_ms: claim.expires_ms,
            },
        );
        let before = t.take_persisted(T0 + S);
        assert_eq!(
            t.retract_detection("crowdsec", "17", ip("203.0.113.9"), T0 + S)
                .label(),
            "refused"
        );
        assert_eq!(t.take_persisted(T0 + S), before);
        assert!(t.is_blocked(ip("203.0.113.9")));
        t.retractions.get_mut(&claim.id()).unwrap().by_nodes.pop();
        assert!(lifted(&t.retract_detection(
            "crowdsec",
            "17",
            ip("203.0.113.9"),
            T0 + 2 * S
        )));
        assert!(!t.is_blocked(ip("203.0.113.9")));
    }

    #[test]
    fn an_event_still_held_needs_no_new_retraction_storage() {
        let mut t = table(1, 64);
        signal(&mut t, "crowdsec", "17", "203.0.113.9", T0, Some(60)).unwrap();
        signal(&mut t, "suricata", "5", "203.0.113.9", T0 + S, None).unwrap();
        fill_retraction_memory(&mut t, 0);
        assert_eq!(
            t.retract_detection("crowdsec", "17", ip("203.0.113.9"), T0 + 2 * S),
            DetectorRetraction::StillHeld
        );
        assert!(t.is_blocked(ip("203.0.113.9")));
        assert_eq!(
            t.retract_detection("crowdsec", "17", ip("203.0.113.9"), T0 + 3 * S),
            DetectorRetraction::Duplicate
        );
        assert_eq!(t.retractions.len(), MAX_KNOWN_CLAIMS);
    }

    fn fill_claim_memory(t: &mut BlockTable<FakeLists>, seed: &Claim) {
        for i in 0..MAX_KNOWN_CLAIMS - t.claims.len() {
            t.claims.insert(
                format!("flood-{i}"),
                Held {
                    claim: Claim {
                        issuer: 2,
                        ..seed.clone()
                    },
                    net: ip("203.0.113.9"),
                    until_ms: seed.expires_ms,
                    end_local: seed.expires_ms,
                    allowed: true,
                    in_quota: false,
                    ended: false,
                },
            );
        }
    }

    #[test]
    fn a_plain_lift_needs_no_free_claim_slot() {
        let mut t = table(1, 64);
        let claim = signal(&mut t, "crowdsec", "17", "203.0.113.9", T0, None)
            .unwrap()
            .claim;
        fill_claim_memory(&mut t, &claim);
        assert_eq!(t.claims.len(), MAX_KNOWN_CLAIMS);
        assert!(lifted(&t.retract_detection(
            "crowdsec",
            "17",
            ip("203.0.113.9"),
            T0 + S
        )));
        assert!(!t.is_blocked(ip("203.0.113.9")));
        // No replacement claim: the lifted one is forgotten (ADR-0025 amendment), so a slot frees.
        assert_eq!(
            t.claims.len(),
            MAX_KNOWN_CLAIMS - 1,
            "no replacement claim needed"
        );
        assert_eq!(t.retractions.len(), 1);
    }

    #[test]
    fn a_shortening_capacity_refusal_keeps_both_event_supports() {
        let mut t = table(1, 64);
        let long = signal(&mut t, "crowdsec", "17", "203.0.113.9", T0, Some(600))
            .unwrap()
            .claim;
        signal(&mut t, "suricata", "5", "203.0.113.9", T0 + S, None).unwrap();
        fill_claim_memory(&mut t, &long);
        let before = t.take_persisted(T0 + 2 * S);
        let out = t.retract_detection("crowdsec", "17", ip("203.0.113.9"), T0 + 2 * S);
        assert_eq!(
            out.label(),
            "refused",
            "capacity is not another holding reason"
        );
        assert_eq!(
            t.take_persisted(T0 + 2 * S),
            before,
            "refusal must preserve supports and replay markers"
        );
        t.claims.remove("flood-0");
        let out = t.retract_detection("crowdsec", "17", ip("203.0.113.9"), T0 + 3 * S);
        assert_eq!(out.label(), "shortened");
        t.tick(T0 + 62 * S);
        assert!(
            !t.is_blocked(ip("203.0.113.9")),
            "remaining Suricata reason ends on time"
        );
    }

    #[test]
    fn a_capacity_refusal_preserves_retraction_intent_for_retry() {
        let mut t = table(1, 64);
        signal(&mut t, "crowdsec", "17", "203.0.113.9", T0, None).unwrap();
        fill_retraction_memory(&mut t, 0);
        let before = t.take_persisted(T0 + S);
        let out = t.retract_detection("crowdsec", "17", ip("203.0.113.9"), T0 + S);
        assert_eq!(
            out.label(),
            "refused",
            "a full record table cannot claim a lift"
        );
        assert!(t.is_blocked(ip("203.0.113.9")));
        assert_eq!(
            t.take_persisted(T0 + S),
            before,
            "refusal must not consume intent"
        );
        t.retractions.remove("flood-0");
        assert!(lifted(&t.retract_detection(
            "crowdsec",
            "17",
            ip("203.0.113.9"),
            T0 + 2 * S
        )));
        assert!(!t.is_blocked(ip("203.0.113.9")));
    }

    #[test]
    fn a_retraction_lifts_a_block_its_event_alone_holds() {
        let mut t = table(1, 64);
        signal(&mut t, "crowdsec", "17", "203.0.113.9", T0, None).unwrap();
        assert!(t.is_blocked(ip("203.0.113.9")));
        let out = t.retract_detection("crowdsec", "17", ip("203.0.113.9"), T0 + S);
        let DetectorRetraction::Lifted {
            retracted,
            reissued,
            unblocked,
        } = &out
        else {
            panic!("expected a lift, got {:?}", out);
        };
        assert_eq!(
            (retracted.len(), reissued, unblocked.as_slice()),
            (1, &None, &[ip("203.0.113.9")][..])
        );
        assert!(!t.is_blocked(ip("203.0.113.9")));
        // Mesh-wide: the claim is in this node's own retractions, which go to its peers.
        assert_eq!(t.take_persisted(T0 + S).retracted.len(), 1);
        assert_eq!(
            t.retract_detection("crowdsec", "17", ip("203.0.113.9"), T0 + 2 * S),
            DetectorRetraction::Duplicate
        );
    }

    #[test]
    fn a_retraction_while_the_target_is_protected_takes_its_claim_back_mesh_wide() {
        // K1: the claim is suspended, not gone, while the address is the host's (ADR-0012). A
        // retraction then must still reach it, or the block returns when the address leaves
        // the host, and peers that adopted the claim keep it for the rest of its TTL.
        let target = ip("203.0.113.9");
        let mut t = table(1, 64);
        let claim = signal(&mut t, "crowdsec", "17", "203.0.113.9", T0, Some(600))
            .unwrap()
            .claim;
        t.recheck(|net| net != target, T0 + S);
        assert!(!t.is_blocked(target), "suspended while protected");
        let out = t.retract_detection("crowdsec", "17", target, T0 + 2 * S);
        let DetectorRetraction::Lifted {
            retracted,
            reissued: None,
            ..
        } = &out
        else {
            panic!("expected the claim taken back, got {:?}", out);
        };
        assert_eq!(retracted, &vec![claim.id()]);
        assert!(
            t.retractions
                .get(&claim.id())
                .is_some_and(|r| r.by_nodes.contains(&1)),
            "in this node's own retractions, which go to its peers"
        );
        assert!(!t.still_blocks(target, T0 + 2 * S));
        t.recheck(|_| true, T0 + 3 * S);
        assert!(
            !t.is_blocked(target),
            "a reason the detector took back does not return with the address"
        );
    }

    #[test]
    fn a_block_shortened_while_protected_stays_suspended_until_the_target_is_allowed() {
        // The shorter claim inherits the target's never-block verdict: issuing it must not
        // enforce a block on an address the host holds now.
        let target = ip("203.0.113.9");
        let mut t = table(1, 64);
        signal(&mut t, "crowdsec", "17", "203.0.113.9", T0, Some(600)).unwrap();
        signal(&mut t, "suricata", "5", "203.0.113.9", T0 + S, None).unwrap();
        t.recheck(|net| net != target, T0 + 2 * S);
        let out = t.retract_detection("crowdsec", "17", target, T0 + 3 * S);
        assert!(
            matches!(
                out,
                DetectorRetraction::Lifted {
                    reissued: Some(_),
                    ..
                }
            ),
            "{:?}",
            out
        );
        assert!(!t.is_blocked(target), "still protected");
        t.recheck(|_| true, T0 + 4 * S);
        assert!(t.is_blocked(target), "Suricata's reason holds once allowed");
        t.tick(T0 + S + 61 * S);
        assert!(!t.is_blocked(target), "and ends with it");
    }

    #[test]
    fn a_retraction_never_lifts_a_block_another_reason_holds() {
        // The property of ADR-0019: another source's event, another event of the same source,
        // or a reason without an id keeps the block.
        for other in ["suricata/5", "crowdsec/18", "anonymous"] {
            let mut t = table(1, 64);
            signal(&mut t, "crowdsec", "17", "203.0.113.9", T0, None).unwrap();
            match other.split_once('/') {
                Some((source, id)) => {
                    signal(&mut t, source, id, "203.0.113.9", T0 + S, None).unwrap();
                }
                None => {
                    detect(&mut t, "203.0.113.9", T0 + S);
                }
            }
            let out = t.retract_detection("crowdsec", "17", ip("203.0.113.9"), T0 + 2 * S);
            assert!(!lifted(&out), "{}: {:?}", other, out);
            assert!(t.is_blocked(ip("203.0.113.9")), "{} holds the block", other);
        }
    }

    #[test]
    fn a_block_shortens_to_what_the_remaining_reasons_justify() {
        // CrowdSec's 3600 s decision and Suricata's 60 s alert: taking back the CrowdSec one
        // leaves the block Suricata alone justifies, not the hour.
        let mut t = table(1, 64);
        let long = POLICY.max.as_secs();
        signal(&mut t, "crowdsec", "17", "203.0.113.9", T0, Some(long)).unwrap();
        signal(&mut t, "suricata", "5", "203.0.113.9", T0 + S, None).unwrap();
        let out = t.retract_detection("crowdsec", "17", ip("203.0.113.9"), T0 + 2 * S);
        let DetectorRetraction::Lifted {
            reissued: Some(claim),
            unblocked,
            ..
        } = &out
        else {
            panic!("expected a shorter claim, got {:?}", out);
        };
        assert!(unblocked.is_empty(), "never unblocked in between");
        assert_eq!(
            claim.expires_ms,
            Some(T0 + S + 60 * S),
            "Suricata's own end"
        );
        assert!(t.is_blocked(ip("203.0.113.9")));
        t.tick(T0 + S + 61 * S);
        assert!(
            !t.is_blocked(ip("203.0.113.9")),
            "ends with Suricata's reason"
        );
    }

    #[test]
    fn a_retraction_before_its_signal_keeps_the_signal_from_blocking() {
        let mut t = table(1, 64);
        assert_eq!(
            t.retract_detection("crowdsec", "17", ip("203.0.113.9"), T0),
            DetectorRetraction::BeforeSignal
        );
        assert!(signal(&mut t, "crowdsec", "17", "203.0.113.9", T0 + S, None).is_none());
        assert!(!t.is_blocked(ip("203.0.113.9")));
    }

    #[test]
    fn a_retraction_works_after_a_restart() {
        let mut a = table(1, 64);
        signal(&mut a, "crowdsec", "17", "203.0.113.9", T0, None).unwrap();
        let saved = serde_json::to_vec(&a.take_persisted(T0 + S)).unwrap();
        let mut b = table(1, 64);
        b.restore(serde_json::from_slice(&saved).unwrap(), |_| true, T0 + S);
        assert!(b.is_blocked(ip("203.0.113.9")));
        assert!(lifted(&b.retract_detection(
            "crowdsec",
            "17",
            ip("203.0.113.9"),
            T0 + 2 * S
        )));
        assert!(!b.is_blocked(ip("203.0.113.9")));
    }

    #[test]
    fn reasons_past_the_per_target_bound_hold_but_cannot_be_retracted() {
        let mut t = table(1, 64);
        let n = MAX_SUPPORT_PER_TARGET + 1;
        for i in 0..n {
            signal(
                &mut t,
                "crowdsec",
                &i.to_string(),
                "203.0.113.9",
                T0 + i as u64,
                None,
            )
            .unwrap();
        }
        for i in 0..n {
            let out = t.retract_detection("crowdsec", &i.to_string(), ip("203.0.113.9"), T0 + S);
            assert!(!lifted(&out), "event {}: {:?}", i, out);
        }
        assert!(
            t.is_blocked(ip("203.0.113.9")),
            "the demoted reason still holds"
        );
    }

    #[test]
    fn a_source_duration_is_the_ttl_within_the_ceiling_and_adds_no_strike() {
        // ADR-0019 T2.
        let mut t = table(1, 64);
        let a = signal(&mut t, "crowdsec", "1", "203.0.113.9", T0, Some(300)).unwrap();
        assert_eq!(a.claim.expires_ms, Some(T0 + 300 * S));
        let b = signal(&mut t, "crowdsec", "2", "203.0.113.10", T0, Some(100_000)).unwrap();
        assert_eq!(
            b.claim.expires_ms,
            Some(T0 + ms(POLICY.max)),
            "capped at --block-ttl-max"
        );
        // No strike was taken: the first escalated detection of the target gets the base TTL.
        t.tick(T0 + 301 * S);
        let c = signal(&mut t, "suricata", "3", "203.0.113.9", T0 + 301 * S, None).unwrap();
        assert_eq!(c.claim.expires_ms, Some(T0 + 301 * S + 60 * S));
    }

    #[test]
    fn a_replayed_event_is_seen_once() {
        let mut t = table(1, 64);
        assert!(t.first_sighting("crowdsec", "17", T0));
        assert!(
            !t.first_sighting("crowdsec", "17", T0 + S),
            "a replay of the same event"
        );
        assert!(
            t.first_sighting("suricata", "17", T0 + S),
            "the same id from another source is another event"
        );
        assert!(t.first_sighting("crowdsec", "18", T0 + S));
        let later = T0 + ms(EVENT_MEMORY) + 2 * S;
        assert!(
            t.first_sighting("crowdsec", "17", later),
            "forgotten after EVENT_MEMORY"
        );
        assert_eq!(t.event_memory(), (1, 0), "expired ids are dropped");
    }

    #[test]
    fn a_replayed_event_is_a_duplicate_after_a_restart() {
        // R27-05 (Codex's probe): event crowdsec/17 blocks until T0+60 s; after a restart at
        // T0+50 s the same event was new again and moved the block's end to T0+110 s.
        let mut a = table(1, 64);
        assert!(a.first_sighting("crowdsec", "17", T0));
        let first = detect(&mut a, "198.51.100.8", T0);
        assert_eq!(first.expires_ms, Some(T0 + 60 * S));
        let saved = serde_json::to_vec(&a.take_persisted(T0 + 50 * S)).unwrap();
        let mut b = table(1, 64);
        b.restore(
            serde_json::from_slice(&saved).unwrap(),
            |_| true,
            T0 + 50 * S,
        );
        assert!(
            !b.first_sighting("crowdsec", "17", T0 + 50 * S),
            "the replayed event was taken as new after the restart"
        );
        assert!(
            b.first_sighting("crowdsec", "18", T0 + 50 * S),
            "a new event still counts"
        );
        // Remembered for EVENT_MEMORY from when it was first seen, restart or not.
        let saved = serde_json::to_vec(&b.take_persisted(T0 + 60 * S)).unwrap();
        let mut c = table(1, 64);
        let late = T0 + ms(EVENT_MEMORY) + S;
        c.restore(serde_json::from_slice(&saved).unwrap(), |_| true, late);
        assert!(
            c.first_sighting("crowdsec", "17", late),
            "forgotten after EVENT_MEMORY"
        );
        assert_eq!(c.event_memory().0, 2, "18 (seen later) is still remembered");
    }

    #[test]
    fn a_new_event_is_saved_even_when_it_adds_no_claim() {
        let mut t = table(1, 64);
        let _ = t.take_persisted(T0);
        assert!(!t.dirty());
        assert!(t.first_sighting("crowdsec", "5", T0));
        assert!(t.dirty(), "a remembered event must reach the state file");
    }

    #[test]
    fn event_memory_is_bounded() {
        let mut t = table(1, 64);
        for i in 0..=MAX_EVENTS {
            assert!(t.first_sighting("x", &i.to_string(), T0));
        }
        assert_eq!(t.event_memory(), (MAX_EVENTS, 1));
        assert!(
            t.first_sighting("x", "0", T0),
            "the oldest id was forgotten to make room"
        );
        assert!(!t.first_sighting("x", &MAX_EVENTS.to_string(), T0));
    }

    #[test]
    fn every_removed_block_leaves_its_outcome() {
        let mut t = table(1, 64);
        let (busy, idle) = (ip("203.0.113.50"), ip("203.0.113.51"));
        detect(&mut t, "203.0.113.50", T0);
        detect(&mut t, "203.0.113.51", T0);
        t.lists.hits.insert(busy, 42);
        // A failed delete leaves no outcome: the entry is still in force.
        t.lists.fail_delete = true;
        t.lift(busy, T0 + 10 * S).unwrap();
        assert!(t.take_outcomes().0.is_empty());
        t.lists.fail_delete = false;
        t.tick(T0 + 11 * S); // the retry succeeds
        let expired_at = T0 + ms(POLICY.base);
        t.tick(expired_at);
        let (outcomes, lost) = t.take_outcomes();
        assert_eq!(lost, 0);
        assert_eq!(
            outcomes,
            vec![
                Outcome {
                    net: busy,
                    cause: "detector: test".into(),
                    hits: Some(42),
                    applied_ms: T0,
                    removed_ms: T0 + 11 * S,
                    modes: EntryModes::default().with(false),
                },
                Outcome {
                    net: idle,
                    cause: "detector: test".into(),
                    hits: Some(0),
                    applied_ms: T0,
                    removed_ms: expired_at,
                    modes: EntryModes::default().with(false),
                },
            ]
        );
        assert!(t.take_outcomes().0.is_empty(), "collected once");
    }

    #[test]
    fn an_outcome_names_the_decision_that_applied_the_block() {
        let mut t = table(1, 64);
        let net = ip("203.0.113.60");
        let peer = Claim {
            issuer: 2,
            kind: ClaimKind::Detector,
            target: "203.0.113.60".into(),
            issued_ms: T0 - S,
            expires_ms: Some(T0 + 600 * S),
            reason: "suricata: \nsid:\u{1b}2001219".into(),
        };
        t.adopt(peer, true, T0);
        // A later local decision on the same target does not change who applied it.
        t.add_local(net, ClaimKind::Operator, "ban", T0 + S)
            .unwrap();
        t.lift(net, T0 + 2 * S).unwrap();
        let (outcomes, _) = t.take_outcomes();
        assert_eq!(outcomes[0].cause, "peer 2: suricata: sid:2001219");
    }

    #[test]
    fn uncollected_outcomes_are_bounded_and_counted() {
        let mut t = table(1, MAX_OUTCOMES + 10);
        for i in 0..(MAX_OUTCOMES + 3) as u32 {
            let net = host(std::net::IpAddr::V4(std::net::Ipv4Addr::from(
                0x0A00_0000 + i,
            )));
            t.add_local(net, ClaimKind::Operator, "x", T0).unwrap();
            t.lift(net, T0 + S).unwrap();
        }
        let (outcomes, lost) = t.take_outcomes();
        assert_eq!((outcomes.len(), lost), (MAX_OUTCOMES, 3));
    }

    #[test]
    fn a_repeat_merged_into_the_running_claim_is_not_new() {
        let mut t = table(1, 64);
        let a = ip("203.0.113.40");
        assert!(t.add_local(a, ClaimKind::Detector, "x", T0).unwrap().new);
        assert!(
            t.add_local(a, ClaimKind::Detector, "x", T0).unwrap().new,
            "escalation"
        );
        // At the cap, repeats within a quarter of the lifetime are the same decision.
        for _ in 0..8 {
            let _ = t.add_local(a, ClaimKind::Detector, "x", T0);
        }
        let repeat = t.add_local(a, ClaimKind::Detector, "x", T0).unwrap();
        assert!(!repeat.new, "the running claim must not be shared again");
    }

    #[test]
    fn detector_blocks_escalate_and_are_capped() {
        let mut t = table(1, 64);
        let a = ip("203.0.113.1");
        let ttl = |t: &mut BlockTable<FakeLists>, now| {
            t.add_local(a, ClaimKind::Detector, "x", now).unwrap().ttl
        };
        assert_eq!(ttl(&mut t, T0), Some(Duration::from_secs(60)));
        assert_eq!(ttl(&mut t, T0), Some(Duration::from_secs(120)));
        assert_eq!(ttl(&mut t, T0), Some(Duration::from_secs(240)));
        assert_eq!(ttl(&mut t, T0), Some(Duration::from_secs(480)));
        // At the cap a repeat that would not extend the block by a quarter is coalesced: it
        // reports the running block instead of adding a claim.
        for _ in 0..40 {
            assert_eq!(ttl(&mut t, T0), Some(Duration::from_secs(480)));
        }
        assert_eq!(
            ttl(&mut t, T0 + 150 * S),
            Some(Duration::from_secs(600)),
            "capped"
        );
        let later = T0 + 150 * S + ms(STRIKE_MEMORY) + S;
        assert_eq!(
            ttl(&mut t, later),
            Some(Duration::from_secs(60)),
            "strikes forgotten"
        );
        // The forgotten count restarts: the next repeat is the second strike, not the
        // tenth (mutation sweep 2026-10-07: the reset in `strike` was untested).
        assert_eq!(ttl(&mut t, later + S), Some(Duration::from_secs(120)));
    }

    /// The table's clock starts at the wall clock (ADR-0017): the offset is near zero until
    /// the wall clock steps.
    #[test]
    fn the_table_clock_starts_on_the_wall_clock() {
        assert!(wall_offset_ms().abs() < 1_000, "{}", wall_offset_ms());
    }

    /// A strike exactly STRIKE_MEMORY old still counts, both for the block it sets and for the
    /// count it leaves.
    /// A peer's block ends at its claim's end, not a millisecond later.
    #[test]
    fn an_enforced_peer_claim_ends_at_its_exact_end() {
        let mut n2 = table(2, 64);
        let claim = detect(&mut n2, "203.0.113.9", T0);
        let end = claim.expires_ms.expect("a detector claim ends");
        let mut n1 = table(1, 64);
        assert_eq!(n1.adopt(claim, true, T0), Adoption::Enforced);
        n1.tick(end - 1);
        assert!(n1.is_blocked(ip("203.0.113.9")));
        n1.tick(end);
        assert!(!n1.is_blocked(ip("203.0.113.9")));
    }

    /// Compacting the strike order keeps the entries that are current, so the least recently
    /// struck target is still the one forgotten (mutation sweep 2026-10-07: compaction that
    /// kept the stale entries left the memory unbounded).
    #[test]
    fn strike_order_compaction_keeps_the_memory_bounded_and_ordered() {
        let v4 = |i: u32| {
            IpNet::from(std::net::IpAddr::from(std::net::Ipv4Addr::from(
                0x0A00_0000 + i,
            )))
        };
        let mut t = table(1, 64);
        let mut now = T0;
        for i in 0..MAX_STRIKES as u32 {
            now += 1;
            t.strike(v4(i), now);
        }
        // Repeats of the newest half push the order past 2 * MAX_STRIKES: it compacts.
        for round in 0..3 {
            for i in (MAX_STRIKES / 2) as u32..MAX_STRIKES as u32 {
                now += 1;
                assert!(t.strike(v4(i), now) >= round + 2);
            }
        }
        assert!(t.strike_order.len() <= 2 * MAX_STRIKES);
        // A new target forgets the least recently struck one: v4(0).
        now += 1;
        t.strike(v4(MAX_STRIKES as u32), now);
        assert_eq!(t.strike_memory(), (MAX_STRIKES, 1));
        assert!(!t.strikes.contains_key(&v4(0)));
        assert!(t.strikes.contains_key(&v4(1)));
    }

    #[test]
    fn a_strike_is_remembered_up_to_its_exact_memory() {
        let mut t = table(1, 64);
        let a = ip("203.0.113.2");
        let ttl = |t: &mut BlockTable<FakeLists>, now| {
            t.add_local(a, ClaimKind::Detector, "x", now).unwrap().ttl
        };
        assert_eq!(ttl(&mut t, T0), Some(Duration::from_secs(60)));
        let edge = T0 + ms(STRIKE_MEMORY);
        assert_eq!(ttl(&mut t, edge), Some(Duration::from_secs(120)));
        assert_eq!(ttl(&mut t, edge), Some(Duration::from_secs(240)));
    }

    /// Every distinct source a detector reports gets a strike. A flood of distinct sources must
    /// not grow that memory past MAX_STRIKES: the oldest are forgotten and counted.
    #[test]
    fn strike_memory_is_bounded_by_count() {
        let v4 = |i: u32| {
            IpNet::from(std::net::IpAddr::from(std::net::Ipv4Addr::from(
                0x0A00_0000 + i,
            )))
        };
        let mut t = table(1, 64);
        let extra = 100;
        for i in 0..(MAX_STRIKES + extra) as u32 {
            let net = v4(i);
            let _ = t.add_local(net, ClaimKind::Detector, "flood", T0 + u64::from(i));
        }
        assert_eq!(t.strike_memory(), (MAX_STRIKES, extra as u64));
        let after = T0 + (MAX_STRIKES + extra) as u64 + S;
        let ttl_of = |t: &mut BlockTable<FakeLists>, net| {
            t.add_local(net, ClaimKind::Detector, "again", after)
                .unwrap()
                .ttl
        };
        // The newest target still has its strike: a repeat now doubles its block.
        let newest = v4((MAX_STRIKES + extra - 1) as u32);
        assert_eq!(ttl_of(&mut t, newest), Some(Duration::from_secs(120)));
        // The oldest was forgotten: it starts over at base.
        let oldest = v4(0);
        assert_eq!(ttl_of(&mut t, oldest), Some(Duration::from_secs(60)));
    }

    /// Ended claims are forgotten, not only unenforced: memory returns to empty. (A mutant that
    /// skipped this in tick kept every dead claim and was caught only by the model fuzzer.)
    #[test]
    fn expired_claims_are_forgotten() {
        let mut t = table(1, 64);
        for i in 0..20u32 {
            let net = IpNet::from(std::net::IpAddr::from(std::net::Ipv4Addr::from(
                0x0A00_0000 + i,
            )));
            t.add_local(net, ClaimKind::Detector, "x", T0).unwrap();
        }
        let mut c = peer_claim(2, "203.0.113.130", T0);
        c.expires_ms = Some(T0 + 60 * S);
        assert_eq!(t.adopt(c, true, T0), Adoption::Enforced);
        assert_eq!(t.claims.len(), 21);
        t.tick(T0 + 61 * S);
        assert_eq!(t.claims.len(), 0, "ended claims are dropped from memory");
        assert!(t.by_target.is_empty());
    }

    #[test]
    fn expiry_unblocks_once_and_a_shorter_repeat_does_not_cut_a_longer_block() {
        let mut t = table(1, 64);
        let a = ip("203.0.113.2");
        detect(&mut t, "203.0.113.2", T0); // 60 s
        detect(&mut t, "203.0.113.2", T0); // 120 s
        assert!(
            t.tick(T0 + 61 * S).is_empty(),
            "the 120 s claim still holds"
        );
        assert!(t.is_blocked(a));
        assert_eq!(t.tick(T0 + 120 * S), vec![a]);
        assert!(t.tick(T0 + 121 * S).is_empty(), "reported once");
        assert_eq!(t.active(), 0);
    }

    #[test]
    fn zero_base_makes_detector_blocks_permanent() {
        let mut t = BlockTable::with_lists(
            FakeLists {
                nets: HashSet::new(),
                capacity: 8,
                fail_delete: false,
                deletes: 0,
                hits: HashMap::new(),
            },
            TtlPolicy {
                base: Duration::ZERO,
                max: Duration::ZERO,
            },
            1,
        );
        let c = t
            .add_local(ip("203.0.113.5"), ClaimKind::Detector, "x", T0)
            .unwrap()
            .claim;
        assert_eq!(c.expires_ms, None);
        assert!(t.tick(T0 + 10_000_000 * S).is_empty());
        assert_eq!(t.active(), 1);
    }

    #[test]
    fn only_the_configuration_lifts_a_static_block() {
        let mut t = table(1, 64);
        let a = ip("198.51.100.1");
        t.add_local(a, ClaimKind::Static, "--block", T0).unwrap();
        assert_eq!(t.lift(a, T0), Err(LiftError::Static));
        detect(&mut t, "198.51.100.1", T0);
        assert_eq!(
            t.lift(a, T0).unwrap().claims,
            1,
            "the detector claim is lifted"
        );
        assert!(t.is_blocked(a), "the static one stays");
        assert_eq!(t.lift(ip("198.51.100.2"), T0), Err(LiftError::NotBlocked));
    }

    #[test]
    fn operator_ban_and_unban() {
        let mut t = table(1, 64);
        let a = ip("198.51.100.3");
        t.add_local(a, ClaimKind::Operator, "operator", T0)
            .unwrap()
            .applied
            .unwrap();
        assert!(
            t.tick(T0 + 10_000_000 * S).is_empty(),
            "operator bans do not expire"
        );
        assert_eq!(
            t.lift(a, T0).unwrap(),
            Lifted {
                claims: 1,
                retracted: vec![]
            }
        );
        assert!(!t.is_blocked(a));
        let (_, lifted) = t.flush_detector(T0);
        assert_eq!(lifted.claims, 0);
    }

    #[test]
    fn a_peer_cannot_retract_another_nodes_claim() {
        // ADR-1: node 2 tries to take back node 1's local detection.
        let mut n1 = table(1, 64);
        let own = detect(&mut n1, "203.0.113.10", T0);
        assert!(n1.retract(2, &[own.id()], T0).is_empty());
        assert!(n1.is_blocked(ip("203.0.113.10")));
        // The issuer may take back its own claim.
        let mut n2 = table(2, 64);
        assert_eq!(n2.adopt(own.clone(), true, T0), Adoption::Enforced);
        assert_eq!(n2.retract(1, &[own.id()], T0), vec![ip("203.0.113.10")]);
        assert!(!n2.is_blocked(ip("203.0.113.10")));
    }

    #[test]
    fn another_nodes_retraction_cannot_displace_the_issuers() {
        // Known claim: node 3 "retracts" node 1's claim after node 1 did.
        let mut n1 = table(1, 64);
        let c = detect(&mut n1, "203.0.113.18", T0);
        let mut n2 = table(2, 64);
        n2.adopt(c.clone(), true, T0);
        n2.retract(1, &[c.id()], T0);
        n2.retract(3, &[c.id()], T0);
        assert!(!n2.is_blocked(ip("203.0.113.18")));
        // Unknown claim: the issuer's retraction arrives first, then node 3's, then the claim.
        let mut n4 = table(4, 64);
        n4.retract(1, &[c.id()], T0);
        n4.retract(3, &[c.id()], T0);
        n4.adopt(c, true, T0);
        assert!(
            !n4.is_blocked(ip("203.0.113.18")),
            "the claim came back to life"
        );
    }

    #[test]
    fn a_retraction_that_arrives_first_still_applies() {
        let mut n1 = table(1, 64);
        let c = detect(&mut n1, "203.0.113.11", T0);
        let mut n2 = table(2, 64);
        n2.retract(1, &[c.id()], T0);
        assert_eq!(n2.adopt(c, true, T0), Adoption::Held("retracted"));
        assert!(!n2.is_blocked(ip("203.0.113.11")));
    }

    #[test]
    fn an_operator_lift_holds_against_every_copy_of_the_lifted_claims() {
        // ADR-2 without a time bound: the lift names claims, so it holds however long a peer's
        // copy lives (the heterogeneous-max refutation), and a new decision is not affected.
        let mut peer = BlockTable::with_lists(
            FakeLists {
                nets: HashSet::new(),
                capacity: 64,
                fail_delete: false,
                deletes: 0,
                hits: HashMap::new(),
            },
            TtlPolicy {
                base: Duration::from_secs(7 * 86_400),
                max: Duration::from_secs(7 * 86_400),
            },
            2,
        );
        let long = detect(&mut peer, "203.0.113.12", T0);
        let mut n1 = table(1, 64);
        let a = ip("203.0.113.12");
        assert_eq!(n1.adopt(long.clone(), true, T0), Adoption::Enforced);
        n1.lift(a, T0 + S).unwrap();
        for day in 0..7 {
            let now = T0 + day * 86_400 * S + 2 * S;
            n1.tick(now);
            assert!(matches!(
                n1.adopt(long.clone(), true, now),
                Adoption::Known | Adoption::Held(_)
            ));
            assert!(!n1.is_blocked(a), "day {}: the lifted claim came back", day);
            // After a restart the peer's copy arrives as new (peer claims are not persisted):
            // only the persisted lift, which names the claim, keeps it out.
            let mut restarted = table(1, 64);
            restarted.restore(n1.take_persisted(now), |_| true, now);
            restarted.adopt(long.clone(), true, now);
            assert!(
                !restarted.is_blocked(a),
                "day {}: back after a restart",
                day
            );
        }
        // A repeat on the peer within a quarter of the block's lifetime is the same decision
        // (coalesced, R26-05), so the lift still holds against it...
        let repeat = detect(&mut peer, "203.0.113.12", T0 + 3 * S);
        assert_eq!(repeat.id(), long.id());
        // ...while a detection that extends the block by a quarter or more is a new claim.
        let later = T0 + 2 * 86_400 * S;
        let fresh = detect(&mut peer, "203.0.113.12", later);
        assert_ne!(fresh.id(), long.id());
        assert_eq!(n1.adopt(fresh, true, later), Adoption::Enforced);
    }

    #[test]
    fn a_peer_claim_is_capped_at_the_local_maximum() {
        let mut peer = BlockTable::with_lists(
            FakeLists {
                nets: HashSet::new(),
                capacity: 8,
                fail_delete: false,
                deletes: 0,
                hits: HashMap::new(),
            },
            TtlPolicy {
                base: Duration::ZERO,
                max: Duration::ZERO,
            },
            2,
        );
        let forever = detect(&mut peer, "203.0.113.13", T0);
        let mut n1 = table(1, 64);
        n1.adopt(forever.clone(), true, T0);
        assert_eq!(n1.tick(T0 + ms(POLICY.max)), vec![ip("203.0.113.13")]);
        assert_eq!(
            n1.adopt(forever, true, T0 + ms(POLICY.max) + S),
            Adoption::Known,
            "not re-imposed"
        );
        assert!(!n1.is_blocked(ip("203.0.113.13")));
    }

    #[test]
    fn a_block_the_map_cannot_take_is_pending_not_counted_and_retried() {
        // F01: desired and applied are kept apart.
        let mut t = table(1, 1);
        detect(&mut t, "198.51.100.20", T0);
        let added = t
            .add_local(ip("198.51.100.21"), ClaimKind::Detector, "x", T0 + 30 * S)
            .unwrap();
        assert!(added.applied.is_err());
        assert_eq!(
            (t.active(), t.pending()),
            (1, 1),
            "only what the kernel enforces is counted"
        );
        assert!(!t.is_blocked(ip("198.51.100.21")));
        t.tick(T0 + 61 * S); // the first block ends, a slot frees, the pending one (to T0+90 s) is retried
        assert!(t.is_blocked(ip("198.51.100.21")));
        assert_eq!(t.pending(), 0);
    }

    #[test]
    fn a_failed_removal_is_not_reported_and_is_retried() {
        // F02: the kernel entry outlives a failed delete; the table keeps trying.
        let mut t = table(1, 8);
        let a = ip("198.51.100.22");
        detect(&mut t, "198.51.100.22", T0);
        t.lists.fail_delete = true;
        assert!(t.tick(T0 + 61 * S).is_empty(), "not reported as unblocked");
        assert!(t.is_blocked(a) && t.lists.nets.contains(&a));
        assert_eq!(t.pending(), 1);
        t.lists.fail_delete = false;
        assert_eq!(t.tick(T0 + 62 * S), vec![a]);
        assert!(!t.lists.nets.contains(&a));
    }

    #[test]
    fn protected_targets_are_known_and_shared_but_not_enforced() {
        let mut n2 = table(2, 8);
        let c = detect(&mut n2, "203.0.113.14", T0);
        let mut n1 = table(1, 8);
        assert_eq!(n1.adopt(c, false, T0), Adoption::Held("protected"));
        assert!(!n1.is_blocked(ip("203.0.113.14")));
        assert_eq!(
            n1.digest_of(2, T0),
            n2.digest(T0),
            "the mesh state converges regardless of policy"
        );
    }

    #[test]
    fn peers_cannot_forge_this_nodes_or_non_detector_claims() {
        let mut n1 = table(1, 8);
        let mut forged = table(1, 8);
        let mine = detect(&mut forged, "203.0.113.15", T0);
        assert!(matches!(n1.adopt(mine, true, T0), Adoption::Refused(_)));
        let mut n2 = table(2, 8);
        let op = n2
            .add_local(ip("203.0.113.16"), ClaimKind::Operator, "x", T0)
            .unwrap()
            .claim;
        assert!(matches!(n1.adopt(op, true, T0), Adoption::Refused(_)));
        let mut odd = detect(&mut n2, "203.0.113.17", T0);
        odd.target = "203.0.113.17/32".into();
        assert!(matches!(n1.adopt(odd, true, T0), Adoption::Refused(_)));
    }

    /// Heap this thread holds while `fill` runs on a fresh table, and the table it built.
    fn heap_of(
        node: u64,
        fill: impl FnOnce(&mut BlockTable<FakeLists>),
    ) -> (i64, BlockTable<FakeLists>) {
        let before = crate::heap_count::live();
        let mut t = table(node, common::BLOCKLIST_CAPACITY as usize);
        fill(&mut t);
        (crate::heap_count::live() - before, t)
    }

    fn net_of(i: usize) -> IpNet {
        ip(&format!(
            "100.{}.{}.{}",
            64 + i / 65536,
            (i / 256) % 256,
            i % 256
        ))
    }

    /// What each bounded collection of the table costs at its bound (heap, state file), and how
    /// a 3-node soak over few addresses fills them (ADR-0013, ADR-0031 rule 5). Measurement, not
    /// a check: run with `cargo test --release -p orchestrator measure_memory_at_bounds -- --ignored --nocapture`.
    #[test]
    #[ignore]
    fn measure_memory_at_bounds() {
        let at = T0;
        let reason = "r".repeat(MAX_REASON_BYTES);
        let mut rows: Vec<(&str, usize, i64, usize)> = Vec::new();
        let saved = |t: &mut BlockTable<FakeLists>| {
            serde_json::to_vec(&t.take_persisted(at)).unwrap().len()
        };
        let (heap, mut t) = heap_of(1, |t| {
            for i in 0..MAX_EVENTS {
                t.record_event("ids", &i.to_string(), at);
            }
        });
        rows.push(("events", MAX_EVENTS, heap, saved(&mut t)));
        let (heap, mut t) = heap_of(1, |t| {
            for i in 0..MAX_REFUSED_CLAIMS {
                let id = blake3::hash(&i.to_le_bytes()).to_hex().to_string();
                t.note_refused(id, 2, Some(at + 1000 * S));
            }
        });
        rows.push((
            "refused peer claims",
            MAX_REFUSED_CLAIMS,
            heap,
            saved(&mut t),
        ));
        let (heap, mut t) = heap_of(1, |t| {
            for i in 0..MAX_STRIKES {
                t.strike(net_of(i), at);
            }
        });
        rows.push(("strikes", MAX_STRIKES, heap, saved(&mut t)));
        let (heap, mut t) = heap_of(1, |t| {
            for i in 0..MAX_SUPPORT_REASONS / MAX_SUPPORT_PER_TARGET {
                for e in 0..MAX_SUPPORT_PER_TARGET {
                    t.note_support(
                        net_of(i),
                        Some(event_key("ids", &format!("{i}-{e}"))),
                        Some(at + 1000 * S),
                    );
                }
            }
        });
        rows.push((
            "support (8 per target)",
            MAX_SUPPORT_REASONS,
            heap,
            saved(&mut t),
        ));
        for (name, len) in [
            ("own claims, reason 4 B", 4),
            ("own claims, reason 512 B", MAX_REASON_BYTES),
        ] {
            let (heap, mut t) = heap_of(1, |t| {
                for i in 0..MAX_KNOWN_CLAIMS {
                    t.issue_own(
                        net_of(i),
                        ClaimKind::Detector,
                        &reason[..len],
                        at,
                        Some(at + 1000 * S),
                    );
                }
            });
            rows.push((name, MAX_KNOWN_CLAIMS, heap, saved(&mut t)));
        }
        let (heap, mut t) = heap_of(1, |t| {
            let ids: Vec<ClaimId> = (0..MAX_KNOWN_CLAIMS)
                .map(|i| blake3::hash(&i.to_le_bytes()).to_hex().to_string())
                .collect();
            t.retract(1, &ids, at);
        });
        rows.push((
            "own retraction records",
            MAX_KNOWN_CLAIMS,
            heap,
            saved(&mut t),
        ));
        let (heap, mut t) = heap_of(1, |t| {
            for i in 0..MAX_KNOWN_CLAIMS {
                let id = blake3::hash(&i.to_le_bytes()).to_hex().to_string();
                t.record_lease(&id, at + 1000 * S, Some(at + 1000 * S));
            }
        });
        rows.push(("lease records", MAX_KNOWN_CLAIMS, heap, saved(&mut t)));
        println!(
            "collection | entries at bound | heap bytes | per entry | state file bytes | per entry"
        );
        for (name, n, heap, file) in &rows {
            println!(
                "{name} | {n} | {heap} | {} | {file} | {}",
                heap / *n as i64,
                file / n
            );
        }
        // Escalation on a few addresses, as `bench/mesh.sh soak` with SOAK_DISTINCT: 3 nodes, 5
        // signals/s at random nodes (one in ten a resend), TTL 180 s doubling to 86 400 s,
        // snapshot repair every 30 s. Per minute: what node 1 holds.
        let distinct: usize = std::env::var("MEASURE_DISTINCT")
            .ok()
            .and_then(|v| v.parse().ok())
            .unwrap_or(256);
        let minutes: u64 = std::env::var("MEASURE_MINUTES")
            .ok()
            .and_then(|v| v.parse().ok())
            .unwrap_or(45);
        let policy = TtlPolicy {
            base: Duration::from_secs(180),
            max: Duration::from_secs(86_400),
        };
        let envelope = Envelope {
            max_active: 16_384,
            max_known: PEER_MAX_KNOWN_DEFAULT,
            max_ttl: policy.max,
            min_prefix_v4: 0,
            min_prefix_v6: 0,
        };
        let before = crate::heap_count::live();
        let mut nodes: Vec<BlockTable<FakeLists>> = (1..=3u64)
            .map(|n| {
                let mut t = table(n, common::BLOCKLIST_CAPACITY as usize);
                t.policy = policy;
                t.configure_peers(envelope, HashMap::new(), Quorum::OFF, at);
                t
            })
            .collect();
        let mut rng: u64 = 1729;
        let mut next = || {
            rng = rng
                .wrapping_mul(6364136223846793005)
                .wrapping_add(1442695040888963407);
            rng >> 33
        };
        let mut k = 0usize;
        println!("min | events | strikes | support | claims (own, retracted) | retraction records | lease records | node 1 heap | node 1 state bytes");
        for second in 0..minutes * 60 {
            let now = at + second * S;
            for _ in 0..5 {
                let i = (next() % 3) as usize;
                if next() % 10 != 0 {
                    k += 1;
                }
                let target = net_of(k % distinct);
                if let Detected::Added(added) =
                    nodes[i].detect(target, "soak", now, Some(("soak", &k.to_string())), None)
                {
                    if added.new {
                        for j in (0..3).filter(|j| *j != i) {
                            nodes[j].adopt(added.claim.clone(), true, now);
                        }
                    }
                }
            }
            if second % 30 == 0 {
                for (i, j) in [(0, 1), (0, 2), (1, 2)] {
                    let (low, high) = nodes.split_at_mut(j);
                    exchange(&mut low[i], &mut high[0], now);
                }
            }
            for n in nodes.iter_mut() {
                n.tick(now);
            }
            if second % 300 == 299 {
                let n = &mut nodes[0];
                let retracted = n.claims.iter().filter(|(id, h)| n.retracted(id, h)).count();
                let support: usize = n.support.values().map(Vec::len).sum();
                let heap = crate::heap_count::live() - before;
                let file = serde_json::to_vec(&n.take_persisted(now)).unwrap().len();
                println!(
                    "{} | {} | {} | {} | {} ({}, {}) | {} | {} | {} | {}",
                    (second + 1) / 60,
                    n.events.len(),
                    n.strikes.len(),
                    support,
                    n.claims.len(),
                    n.known_of(1),
                    retracted,
                    n.retractions.len(),
                    n.lease_ends.len(),
                    heap / 3,
                    file
                );
            }
        }
    }

    #[test]
    fn the_state_taken_under_the_lock_sorts_to_the_file_order() {
        // ADR-0031 RC-2: submit_state takes the durable part unsorted under the table lock and
        // the writer sorts it. Sorted, it is the state the sorted take gives, and every list
        // the file keeps in order is in order.
        let n = 48;
        let mut t = table(1, common::BLOCKLIST_CAPACITY as usize);
        for i in 0..n {
            t.record_event("ids", &i.to_string(), T0);
            t.note_support(
                net_of(i),
                Some(event_key("ids", &i.to_string())),
                Some(T0 + 1000 * S),
            );
            t.issue_own(net_of(i), ClaimKind::Detector, "r", T0, Some(T0 + 1000 * S));
        }
        let ids: Vec<ClaimId> = (0..n)
            .map(|i| blake3::hash(&i.to_le_bytes()).to_hex().to_string())
            .collect();
        t.retract(1, &ids, T0);
        for id in &ids {
            t.record_lease(id, T0 + 1000 * S, Some(T0 + 1000 * S));
        }
        for i in n..2 * n {
            // an operator lift of a detector claim is kept as a record (one of an operator
            // claim simply forgets it)
            t.issue_own(net_of(i), ClaimKind::Detector, "r", T0, Some(T0 + 1000 * S));
            t.lift(net_of(i), T0).unwrap();
        }
        let mut taken = t.take_persisted_unsorted(T0);
        let sorted = t.take_persisted(T0);
        let claim_ids: Vec<ClaimId> = sorted.claims.iter().map(Claim::id).collect();
        assert!(claim_ids.len() >= n && claim_ids.is_sorted());
        assert!(sorted.operator_lifts.len() >= n && sorted.operator_lifts.is_sorted());
        assert!(sorted.retracted.len() >= n && sorted.retracted.is_sorted());
        assert!(sorted.peer_ends.len() >= n && sorted.peer_ends.is_sorted());
        assert!(sorted.support.len() >= n && sorted.support.is_sorted());
        taken.sort();
        assert_eq!(taken, sorted);
    }

    /// Every bound at once, in a process of its own so its RSS is not the earlier fills' freed
    /// memory: `cargo test --release -p orchestrator measure_memory_at_all_bounds -- --ignored
    /// --nocapture --exact block_table::tests::measure_memory_at_all_bounds`.
    #[test]
    #[ignore]
    fn measure_memory_at_all_bounds() {
        let at = T0;
        let reason = "r".repeat(MAX_REASON_BYTES);
        // MEASURE_SHARE=<percent> fills every table to that share of its bound instead.
        let share: usize = std::env::var("MEASURE_SHARE")
            .ok()
            .and_then(|v| v.parse().ok())
            .unwrap_or(100);
        let upto = |bound: usize| bound * share / 100;
        // Every bound at once in one table (claims all own, 512-byte reasons): the worst case
        // the table can hold, its RSS on this host's allocator, and what one state write costs.
        let rss_kb = || {
            std::fs::read_to_string("/proc/self/status")
                .ok()
                .and_then(|s| {
                    s.lines()
                        .find(|l| l.starts_with("VmRSS:"))?
                        .split_whitespace()
                        .nth(1)?
                        .parse::<i64>()
                        .ok()
                })
        };
        let rss_before = rss_kb();
        let (heap, mut t) = heap_of(1, |t| {
            for i in 0..upto(MAX_EVENTS) {
                t.record_event("ids", &i.to_string(), at);
            }
            for i in 0..upto(MAX_STRIKES) {
                t.strike(net_of(i), at);
            }
            // The most targets with the most reasons at once: every target the table can hold
            // has a reason, and the rest of MAX_SUPPORT_REASONS are spread over them (more
            // targets cost more than more reasons per target).
            for e in 0..MAX_SUPPORT_REASONS / MAX_SUPPORT_TARGETS {
                for i in 0..upto(MAX_SUPPORT_TARGETS) {
                    t.note_support(
                        net_of(i),
                        Some(event_key("ids", &format!("{i}-{e}"))),
                        Some(at + 1000 * S),
                    );
                }
            }
            for i in 0..upto(MAX_KNOWN_CLAIMS) {
                t.issue_own(
                    net_of(i),
                    ClaimKind::Detector,
                    &reason,
                    at,
                    Some(at + 1000 * S),
                );
            }
            let ids: Vec<ClaimId> = (0..upto(MAX_KNOWN_CLAIMS))
                .map(|i| blake3::hash(&i.to_le_bytes()).to_hex().to_string())
                .collect();
            t.retract(1, &ids, at);
            for id in &ids {
                t.record_lease(id, at + 1000 * S, Some(at + 1000 * S));
            }
        });
        let rss_after = rss_kb();
        // What a maintenance tick does with the table besides the state copy (main.rs), each
        // under its own lock: expiry and kernel retries, the gauges, and every 15 s the digest.
        let timed = |f: &mut dyn FnMut()| {
            let started = std::time::Instant::now();
            f();
            started.elapsed()
        };
        let tick = timed(&mut || {
            t.tick(at);
        });
        let gauges = timed(&mut || {
            let _ = (
                t.active_by_family(),
                t.pending(),
                t.oldest_pending(at),
                t.event_memory(),
                t.strike_memory(),
                t.waiting_claims(at),
            );
        });
        let digest = timed(&mut || {
            let _ = t.digest(at);
        });
        // submit_state holds the table lock for take_persisted_unsorted only; the writer thread
        // sorts and serializes.
        let copy_before = crate::heap_count::live();
        let started = std::time::Instant::now();
        let mut state = t.take_persisted_unsorted(at);
        let locked = started.elapsed();
        // The state writer keeps at most two such copies (one written, one handed over) and
        // the serialized bytes of one: memory on top of the table's while the table changes.
        let copy_heap = crate::heap_count::live() - copy_before;
        let path = std::env::temp_dir().join(format!("measure-state-{}.json", std::process::id()));
        let started = std::time::Instant::now();
        state.sort();
        crate::state_store::save_state(&path, &state).unwrap();
        let write = started.elapsed();
        let bytes = serde_json::to_vec(&state).unwrap();
        assert_eq!(
            state,
            t.take_persisted(at),
            "the writer's order is the sorted take's"
        );
        std::fs::remove_file(&path).unwrap();
        println!(
            "{share} % of all bounds | heap {heap} bytes | RSS +{} kB | state file {} bytes | copy taken under the lock {copy_heap} heap bytes | take_persisted_unsorted under the lock {:?} | writer (sort, serialize, write, fsync, rename) {:?} | tick {tick:?} | gauges {gauges:?} | digest {digest:?}",
            rss_after.zip(rss_before).map_or(-1, |(a, b)| a - b),
            bytes.len(),
            locked,
            write
        );
        drop(t);
    }

    /// Two nodes exchange snapshots (claims + own retractions), in both directions.
    fn exchange(a: &mut BlockTable<FakeLists>, b: &mut BlockTable<FakeLists>, now: u64) {
        let (ac, ar) = a.snapshot(now);
        let (bc, br) = b.snapshot(now);
        for c in ac {
            b.adopt(c, true, now);
        }
        b.retract(a.node_id, &ar, now);
        for c in bc {
            a.adopt(c, true, now);
        }
        a.retract(b.node_id, &br, now);
    }

    /// Every node's view of every issuer's claims equals that issuer's own digest.
    fn converged(nodes: &[&BlockTable<FakeLists>], now: u64) -> bool {
        nodes.iter().all(|issuer| {
            let own = issuer.digest(now);
            nodes
                .iter()
                .all(|n| n.digest_of(issuer.node_id, now) == own)
        })
    }

    /// RC-2: `digest_from` (sort_unstable, one hash over the concatenation) gives the digest the
    /// mesh has always compared: one BLAKE3 update per id in ascending order. Peers on either
    /// side of an upgrade must agree, or every digest exchange asks for a snapshot.
    #[test]
    fn the_digest_is_the_hash_of_the_ids_in_order() {
        let ids: Vec<ClaimId> = (0..2000u32)
            .rev()
            .map(|i| blake3::hash(&i.to_le_bytes()).to_hex().to_string())
            .collect();
        let mut sorted = ids.clone();
        sorted.sort();
        let mut hasher = blake3::Hasher::new();
        for id in &sorted {
            hasher.update(id.as_bytes());
        }
        assert_eq!(digest_from(ids), hasher.finalize().to_hex().to_string());
        assert_eq!(
            digest_from(Vec::new()),
            blake3::Hasher::new().finalize().to_hex().to_string()
        );
    }

    #[test]
    fn one_exchange_with_each_issuer_converges_including_retractions() {
        let (mut n1, mut n2, mut n3) = (table(1, 64), table(2, 64), table(3, 64));
        detect(&mut n1, "203.0.113.30", T0);
        let c2 = detect(&mut n2, "203.0.113.31", T0);
        exchange(&mut n1, &mut n2, T0);
        exchange(&mut n1, &mut n3, T0);
        exchange(&mut n2, &mut n3, T0);
        assert!(converged(&[&n1, &n2, &n3], T0));
        // n2 retracts its claim while n3 is cut off; n3's view of n2 differs until they exchange.
        n2.retract(2, &[c2.id()], T0 + S);
        exchange(&mut n1, &mut n2, T0 + S);
        assert_ne!(n3.digest_of(2, T0 + S), n2.digest(T0 + S));
        exchange(&mut n2, &mut n3, T0 + 2 * S);
        assert!(converged(&[&n1, &n2, &n3], T0 + 2 * S));
        assert!(!n3.is_blocked(ip("203.0.113.31")));
        assert!(n3.is_blocked(ip("203.0.113.30")));
    }

    #[test]
    fn a_snapshot_carries_only_the_nodes_own_claims() {
        // R26-01: n1 knows n2's claim but never passes it on in n2's name.
        let mut n2 = table(2, 64);
        let theirs = detect(&mut n2, "203.0.113.32", T0);
        let mut n1 = table(1, 64);
        n1.adopt(theirs, true, T0);
        let mine = detect(&mut n1, "203.0.113.33", T0);
        let (claims, _) = n1.snapshot(T0);
        assert_eq!(claims, vec![mine]);
    }

    #[test]
    fn a_revoked_origin_stops_counting() {
        let mut n2 = table(2, 64);
        let c = detect(&mut n2, "203.0.113.34", T0);
        let mut n1 = table(1, 64);
        n1.set_pinned([2].into_iter().collect(), T0);
        assert_eq!(n1.adopt(c.clone(), true, T0), Adoption::Enforced);
        n1.set_pinned(HashSet::new(), T0 + S); // node 2 removed from the peers file
        assert!(!n1.is_blocked(ip("203.0.113.34")));
        let mut n3 = table(3, 64);
        n3.set_pinned([2].into_iter().collect(), T0);
        let unknown = detect(&mut table(9, 8), "203.0.113.35", T0);
        assert_eq!(
            n3.adopt(unknown, true, T0),
            Adoption::Held("revoked"),
            "an unknown origin"
        );
    }

    #[test]
    fn a_flush_lifts_all_detector_claims_and_retracts_own_ones() {
        let mut n2 = table(2, 64);
        let theirs = detect(&mut n2, "203.0.113.40", T0);
        let mut n1 = table(1, 64);
        n1.adopt(theirs, true, T0);
        let mine = detect(&mut n1, "203.0.113.41", T0);
        n1.add_local(ip("203.0.113.42"), ClaimKind::Operator, "x", T0)
            .unwrap();
        let (lifted_nets, lifted) = n1.flush_detector(T0);
        assert_eq!(lifted_nets.len(), 2);
        assert_eq!(lifted.retracted, vec![mine.id()]);
        assert!(n1.is_blocked(ip("203.0.113.42")), "operator bans stay");
    }

    #[test]
    fn a_restore_keeps_every_bounded_table_within_its_runtime_bound() {
        // F3: a state file is bytes on disk, not a promise of the runtime bounds; a restore
        // past them must not hold more than the running table ever could.
        let mut t = table(1, 64);
        let wall = t.to_wall(T0);
        let state = Persisted {
            operator_lifts: vec![("lifted-by-operator".to_string(), None)],
            retracted: (0..=MAX_KNOWN_CLAIMS)
                .map(|i| (format!("retracted-{i}"), Some(wall + 600 * S)))
                .collect(),
            claims: (0..=MAX_KNOWN_CLAIMS as u64)
                .map(|i| Claim {
                    issuer: 1,
                    kind: ClaimKind::Detector,
                    target: "203.0.113.9".to_string(),
                    issued_ms: wall - i,
                    expires_ms: None,
                    reason: "test".to_string(),
                })
                .collect(),
            events: (0..=MAX_EVENTS as u128)
                .map(|i| (crate::p2p::to_hex(&i.to_be_bytes()), wall))
                .collect(),
            support: (0..=MAX_SUPPORT_TARGETS as u32)
                .map(|i| {
                    let net = host(IpAddr::from(std::net::Ipv4Addr::from(0x0a00_0000 + i)));
                    (show(&net), vec![(None, None)])
                })
                .collect(),
            ..Persisted::default()
        };
        let (restored, refused) = t.restore(state, |_| true, T0);
        assert!(
            t.retractions.len() <= MAX_KNOWN_CLAIMS,
            "{} retraction records",
            t.retractions.len()
        );
        assert!(
            t.retractions
                .get("lifted-by-operator")
                .is_some_and(|r| r.operator),
            "operator lifts are kept first: no peer can resend them"
        );
        assert!(
            t.claims.len() <= MAX_KNOWN_CLAIMS,
            "{} claims",
            t.claims.len()
        );
        assert_eq!(
            (restored, refused),
            (MAX_KNOWN_CLAIMS, 1),
            "the cut is counted"
        );
        assert!(t.events.len() <= MAX_EVENTS, "{} events", t.events.len());
        assert!(t.support.len() <= MAX_SUPPORT_TARGETS);
        assert_eq!(
            t.restore_dropped,
            Dropped {
                claims: 1,
                retractions: 2,
                events: 1,
                support: 1,
            },
            "each cut is counted once, exactly"
        );
    }

    /// At a full table a record or reason for something already restored merges and takes no
    /// new room; a support reason ending exactly now is over (STATE-P2 boundaries).
    #[test]
    fn a_full_restore_merges_into_what_it_holds_and_drops_only_new_entries() {
        let mut t = table(1, 64);
        let wall = t.to_wall(T0);
        let ids = |p: &'static str| (0..MAX_KNOWN_CLAIMS).map(move |i| format!("{p}-{i}"));
        let target = |i: u32| {
            show(&host(IpAddr::from(std::net::Ipv4Addr::from(
                0x0a00_0000 + i,
            ))))
        };
        let state = Persisted {
            operator_lifts: ids("lift")
                .chain(["lift-0".to_string()])
                .map(|id| (id, None))
                .collect(),
            retracted: vec![("lift-1".to_string(), None)],
            support: (0..MAX_SUPPORT_TARGETS as u32)
                .map(|i| (target(i), vec![(None, None)]))
                .chain([
                    (
                        target(0),
                        vec![(Some(crate::p2p::to_hex(&[7u8; 16])), None)],
                    ),
                    (target(9_999_999), vec![(None, Some(wall))]),
                ])
                .collect(),
            ..Persisted::default()
        };
        t.restore(state, |_| true, T0);
        assert_eq!(t.retractions.len(), MAX_KNOWN_CLAIMS);
        assert!(t
            .retractions
            .get("lift-1")
            .is_some_and(|r| r.operator && r.by_nodes.contains(&1)));
        assert_eq!(t.support.len(), MAX_SUPPORT_TARGETS);
        let first = canonical(parse_target(&target(0)).unwrap());
        assert_eq!(
            t.support.get(&first).map(Vec::len),
            Some(2),
            "a reason for a held target merges"
        );
        assert_eq!(
            t.restore_dropped,
            Dropped::default(),
            "nothing new was refused"
        );
    }

    /// Restored lease records keep the runtime bound and drop records past their retention
    /// (LEASE-C1, STATE-P2).
    #[test]
    fn restored_lease_records_keep_the_bound_and_drop_those_past_retention() {
        let mut t = table(1, 64);
        let wall = t.to_wall(T0);
        let state = Persisted {
            peer_ends: (0..=MAX_KNOWN_CLAIMS)
                .map(|i| (format!("lease-{i}"), wall + 600 * S, Some(wall + 3600 * S)))
                .collect(),
            ..Persisted::default()
        };
        t.restore(state, |_| true, T0);
        assert_eq!(t.lease_ends.len(), MAX_KNOWN_CLAIMS);
        let mut t = table(1, 64);
        let ended = wall.saturating_sub(ms(FORGET_GRACE) + S);
        let state = Persisted {
            peer_ends: vec![("past-retention".to_string(), ended, Some(ended))],
            ..Persisted::default()
        };
        t.restore(state, |_| true, T0);
        assert!(
            t.lease_ends.is_empty(),
            "a record past its retention is not restored"
        );
    }

    /// Operator lifts past the bound are counted like any other retraction record (STATE-P2).
    #[test]
    fn operator_lifts_past_the_bound_are_counted() {
        let mut t = table(1, 64);
        let state = Persisted {
            operator_lifts: (0..=MAX_KNOWN_CLAIMS)
                .map(|i| (format!("lift-{i}"), None))
                .collect(),
            ..Persisted::default()
        };
        t.restore(state, |_| true, T0);
        assert_eq!(t.retractions.len(), MAX_KNOWN_CLAIMS);
        assert_eq!(t.restore_dropped.retractions, 1);
    }

    /// A block meant but not written (no room in the kernel map) still blocks for the answer;
    /// so does an entry left in the map with no claim wanting it (IPC-R1).
    #[test]
    fn a_wanted_block_not_yet_written_still_blocks() {
        let mut t = table(1, 1);
        t.add_local(ip("203.0.113.1"), ClaimKind::Operator, "a", T0)
            .unwrap();
        let _ = t.add_local(ip("203.0.113.2"), ClaimKind::Operator, "b", T0);
        assert!(
            !t.is_blocked(ip("203.0.113.2")),
            "precondition: the map is full"
        );
        assert!(t.still_blocks(ip("203.0.113.2"), T0));
    }

    #[test]
    fn decisions_and_lifts_survive_a_restart() {
        // ADR-4, and F1 across restarts: a lifted peer claim stays lifted after the restart.
        let mut n2 = table(2, 64);
        let theirs = detect(&mut n2, "203.0.113.50", T0);
        let mut n1 = table(1, 64);
        n1.add_local(ip("203.0.113.51"), ClaimKind::Operator, "op", T0)
            .unwrap();
        detect(&mut n1, "203.0.113.52", T0);
        n1.adopt(theirs.clone(), true, T0);
        n1.lift(ip("203.0.113.50"), T0).unwrap();
        assert!(n1.dirty());
        let saved = n1.take_persisted(T0);
        let bytes = serde_json::to_vec(&saved).unwrap();

        let mut again = table(1, 64);
        let restored: Persisted = serde_json::from_slice(&bytes).unwrap();
        assert_eq!(again.restore(restored, |_| true, T0 + S), (2, 0));
        assert!(again.is_blocked(ip("203.0.113.51")));
        assert!(again.is_blocked(ip("203.0.113.52")));
        assert_eq!(
            again.adopt(theirs, true, T0 + S),
            Adoption::Held("retracted")
        );
        assert!(!again.is_blocked(ip("203.0.113.50")));
        // A target protected since the last run is not re-enforced.
        let mut guarded = table(1, 64);
        let (ok, refused) = guarded.restore(
            serde_json::from_slice(&bytes).unwrap(),
            |n| n != ip("203.0.113.51"),
            T0 + S,
        );
        assert_eq!((ok, refused), (1, 1));
        assert!(!guarded.is_blocked(ip("203.0.113.51")));
    }

    const QUORUM2: Quorum = Quorum {
        k: 2,
        wide_v4: 24,
        wide_v6: 64,
    };

    fn limited(
        node: u64,
        default: Envelope,
        per_peer: &[(u64, Envelope)],
    ) -> BlockTable<FakeLists> {
        let mut t = table(node, 64);
        t.configure_peers(default, per_peer.iter().copied().collect(), QUORUM2, T0);
        t
    }

    #[test]
    fn a_wide_prefix_from_one_peer_waits_for_a_second_node() {
        // ADR-7: a single (possibly compromised) peer cannot cut a /20 off this node.
        let (mut n2, mut n3) = (table(2, 64), table(3, 64));
        let wide = "198.51.96.0/20";
        let c2 = detect(&mut n2, wide, T0);
        let c3 = detect(&mut n3, wide, T0);
        let mut n1 = limited(1, Envelope::unlimited(POLICY.max), &[]);
        assert_eq!(n1.adopt(c2.clone(), true, T0), Adoption::Held("quorum"));
        assert!(!n1.is_blocked(ip(wide)));
        // The same peer repeating itself is still one node.
        let again = detect(&mut n2, wide, T0 + 1);
        assert_eq!(n1.adopt(again, true, T0), Adoption::Held("quorum"));
        assert!(
            !n1.is_blocked(ip(wide)),
            "one peer reached the quorum alone"
        );
        assert_eq!(
            n1.adopt(c3.clone(), true, T0),
            Adoption::Enforced,
            "two nodes agree"
        );
        n1.retract(3, &[c3.id()], T0 + S);
        assert!(!n1.is_blocked(ip(wide)), "back below the quorum");
        // This node's own claim counts as one node.
        let mut n4 = limited(4, Envelope::unlimited(POLICY.max), &[]);
        n4.adopt(c2, true, T0);
        detect(&mut n4, wide, T0);
        assert!(n4.is_blocked(ip(wide)));
        // Narrow targets need no quorum.
        let host = detect(&mut n2, "198.51.100.5", T0);
        assert_eq!(n1.adopt(host, true, T0), Adoption::Enforced);
    }

    #[test]
    fn a_local_wide_block_needs_no_quorum() {
        let mut n1 = limited(1, Envelope::unlimited(POLICY.max), &[]);
        detect(&mut n1, "198.51.96.0/20", T0);
        assert!(n1.is_blocked(ip("198.51.96.0/20")));
    }

    /// The envelope decides enforcement, not only the reason a claim is held: with no quorum in
    /// the way, a peer's claim wider than its envelope blocks nothing, for IPv4 and IPv6 alike,
    /// and a claim exactly at the envelope's prefix is enforced (mutation sweep 2026-10-07).
    /// A peer's claim that has already ended is refused, at its exact end too; one still running
    /// is taken (mutation sweep 2026-10-07: `claim_live` could return true unnoticed).
    #[test]
    fn an_ended_peer_claim_is_refused_up_to_its_exact_end() {
        let mut n2 = table(2, 64);
        let claim = detect(&mut n2, "203.0.113.9", T0);
        let end = claim.expires_ms.expect("a detector claim ends");
        let mut late = table(1, 64);
        assert_eq!(
            late.adopt(claim.clone(), true, end),
            Adoption::Refused("expired")
        );
        assert!(!late.is_blocked(ip("203.0.113.9")));
        let mut on_time = table(1, 64);
        assert_eq!(on_time.adopt(claim, true, end - 1), Adoption::Enforced);
    }

    /// A full retraction memory takes no new record from a peer (a flood cannot grow it).
    #[test]
    fn a_full_retraction_memory_takes_no_new_peer_record() {
        let mut t = table(1, 64);
        fill_retraction_memory(&mut t, 0);
        t.retract(2, &["unseen".to_string()], T0);
        assert_eq!(t.retractions.len(), MAX_KNOWN_CLAIMS);
        assert!(!t.retractions.contains_key("unseen"));
    }

    #[test]
    fn a_long_reason_is_cut_on_a_character_boundary_within_the_limit() {
        let reason = "\u{e9}".repeat(MAX_REASON_BYTES); // two bytes each
        let cut = bounded_reason(&format!("x{}", reason));
        assert!(cut.len() <= MAX_REASON_BYTES, "{}", cut.len());
        assert_eq!(
            cut.len(),
            MAX_REASON_BYTES - 1,
            "only the split character is dropped"
        );
        assert!(reason.starts_with(&cut[1..]));
    }

    #[test]
    fn support_ends_merge_to_the_later_one_and_no_end_wins() {
        assert_eq!(later(Some(1), Some(2)), Some(2));
        assert_eq!(later(Some(5), Some(2)), Some(5));
        assert_eq!(later(None, Some(2)), None);
        assert_eq!(later(Some(2), None), None);
    }

    #[test]
    fn the_quorum_applies_only_to_prefixes_wider_than_its_bound() {
        for (net, applies) in [
            ("203.0.113.0/23", true),
            ("203.0.113.0/24", false),
            ("2001:db8::/63", true),
            ("2001:db8::/64", false),
        ] {
            assert_eq!(QUORUM2.applies(&ip(net)), applies, "{}", net);
        }
        assert!(!Quorum { k: 1, ..QUORUM2 }.applies(&ip("203.0.113.0/16")));
    }

    #[test]
    fn an_out_of_envelope_claim_is_never_enforced_for_either_family() {
        let mut n2 = table(2, 64);
        let narrow = Envelope {
            min_prefix_v4: 24,
            min_prefix_v6: 64,
            ..Envelope::unlimited(POLICY.max)
        };
        let mut n1 = table(1, 64);
        n1.configure_peers(
            Envelope::unlimited(POLICY.max),
            [(2, narrow)].into_iter().collect(),
            Quorum::OFF,
            T0,
        );
        for (wide, edge) in [
            ("203.0.113.0/23", "198.51.100.0/24"),
            ("2001:db8::/63", "2001:db8:1::/64"),
        ] {
            let claim = detect(&mut n2, wide, T0);
            assert_eq!(
                n1.adopt(claim, true, T0),
                Adoption::Held("envelope"),
                "{}",
                wide
            );
            assert!(
                !n1.is_blocked(ip(wide)),
                "{} is outside node 2's envelope",
                wide
            );
            let claim = detect(&mut n2, edge, T0);
            assert_eq!(n1.adopt(claim, true, T0), Adoption::Enforced, "{}", edge);
            assert!(
                n1.is_blocked(ip(edge)),
                "{} is at the envelope's prefix",
                edge
            );
        }
        // This node's own claims are not bound by any peer's envelope.
        detect(&mut n1, "192.0.2.0/23", T0);
        assert!(n1.is_blocked(ip("192.0.2.0/23")));
    }

    #[test]
    fn a_peers_envelope_bounds_what_it_can_block_here() {
        let mut n2 = table(2, 64);
        let (a, b, c) = (
            detect(&mut n2, "203.0.113.70", T0),
            detect(&mut n2, "203.0.113.71", T0),
            detect(&mut n2, "203.0.113.72", T0),
        );
        let wide = detect(&mut n2, "203.0.113.0/24", T0);
        let tight = Envelope {
            max_active: 2,
            max_known: PEER_MAX_KNOWN_DEFAULT,
            max_ttl: Duration::from_secs(30),
            min_prefix_v4: 32,
            min_prefix_v6: 128,
        };
        let mut n1 = limited(1, Envelope::unlimited(POLICY.max), &[(2, tight)]);
        assert_eq!(n1.adopt(a, true, T0), Adoption::Enforced);
        assert_eq!(n1.adopt(b, true, T0), Adoption::Enforced);
        assert_eq!(
            n1.adopt(c, true, T0),
            Adoption::Held("quota"),
            "third of two slots"
        );
        assert_eq!(n1.adopt(wide, true, T0), Adoption::Held("envelope"));
        // max_ttl: the 60 s claims end here after 30 s, and the waiting claim takes a slot.
        n1.tick(T0 + 31 * S);
        assert!(!n1.is_blocked(ip("203.0.113.70")));
        assert!(
            n1.is_blocked(ip("203.0.113.72")),
            "promoted into the freed slot"
        );
        // Other peers keep the default envelope.
        let mut n3 = table(3, 64);
        assert_eq!(
            n1.adopt(detect(&mut n3, "203.0.113.73", T0), true, T0 + 31 * S),
            Adoption::Enforced
        );
    }

    #[test]
    fn a_retraction_frees_the_issuers_slot() {
        let mut n2 = table(2, 64);
        let (a, b) = (
            detect(&mut n2, "203.0.113.80", T0),
            detect(&mut n2, "203.0.113.81", T0),
        );
        let one = Envelope {
            max_active: 1,
            max_known: PEER_MAX_KNOWN_DEFAULT,
            ..Envelope::unlimited(POLICY.max)
        };
        let mut n1 = limited(1, one, &[]);
        n1.adopt(a.clone(), true, T0);
        assert_eq!(n1.adopt(b, true, T0), Adoption::Held("quota"));
        n1.retract(2, &[a.id()], T0 + S);
        n1.tick(T0 + 2 * S);
        assert!(n1.is_blocked(ip("203.0.113.81")));
    }

    #[test]
    fn envelopes_do_not_change_the_shared_mesh_state() {
        // Held claims are still known and shared: digests converge whatever each node enforces.
        let mut n2 = table(2, 64);
        let wide = detect(&mut n2, "198.51.96.0/20", T0);
        let mut n1 = limited(1, Envelope::unlimited(POLICY.max), &[]);
        n1.adopt(wide, true, T0);
        assert_eq!(n1.digest_of(2, T0), n2.digest(T0));
    }

    #[test]
    fn operator_bans_can_be_listed_and_flushed_with_everything_but_static() {
        let mut t = table(1, 64);
        t.add_local(ip("198.51.100.1"), ClaimKind::Static, "--block", T0)
            .unwrap();
        t.add_local(ip("198.51.100.2"), ClaimKind::Operator, "op", T0)
            .unwrap();
        t.add_local(ip("198.51.100.0/24"), ClaimKind::Operator, "op", T0)
            .unwrap();
        detect(&mut t, "198.51.100.3", T0);
        assert_eq!(
            t.operator_targets(T0),
            vec![ip("198.51.100.0/24"), ip("198.51.100.2")]
        );
        let (lifted, _) = t.flush_all(T0);
        assert_eq!(lifted.len(), 3);
        assert!(t.operator_targets(T0).is_empty());
        assert!(t.is_blocked(ip("198.51.100.1")), "--block stays");
        assert_eq!(t.active(), 1);
    }

    #[test]
    fn retractions_are_forgotten_after_their_horizon() {
        // R26-03: a retraction record ends with its claim (or a bounded wait for an unseen one);
        // only a claim that never expires keeps its tombstone.
        let mut n2 = table(2, 64);
        let finite = detect(&mut n2, "203.0.113.90", T0);
        let mut n1 = table(1, 64);
        n1.adopt(finite.clone(), true, T0);
        n1.retract(2, &[finite.id()], T0);
        n1.retract(2, &["f".repeat(64)], T0); // a claim n1 has never seen
        let mut forever_src = BlockTable::with_lists(
            FakeLists {
                nets: HashSet::new(),
                capacity: 8,
                fail_delete: false,
                deletes: 0,
                hits: HashMap::new(),
            },
            TtlPolicy {
                base: Duration::ZERO,
                max: Duration::ZERO,
            },
            3,
        );
        let forever = detect(&mut forever_src, "203.0.113.91", T0);
        n1.adopt(forever.clone(), true, T0);
        n1.retract(3, &[forever.id()], T0);
        assert_eq!(n1.retractions.len(), 3);
        n1.tick(T0 + ms(POLICY.max) + S);
        assert_eq!(
            n1.retractions.len(),
            3,
            "kept for FORGET_GRACE past the horizon"
        );
        n1.tick(T0 + ms(POLICY.max) + ms(FORGET_GRACE) + S);
        assert_eq!(
            n1.retractions.keys().cloned().collect::<Vec<_>>(),
            vec![forever.id()],
            "finite and unseen tombstones end; the never-expiring claim keeps its own"
        );
    }

    #[test]
    fn a_claims_reason_is_bounded() {
        let mut t = table(1, 8);
        let long = "x".repeat(4 * MAX_REASON_BYTES);
        let c = t
            .add_local(ip("203.0.113.92"), ClaimKind::Detector, &long, T0)
            .unwrap()
            .claim;
        assert_eq!(c.reason.len(), MAX_REASON_BYTES);
        let mut peer_claim = detect(&mut table(2, 8), "203.0.113.93", T0);
        peer_claim.reason = long;
        assert!(matches!(
            t.adopt(peer_claim, true, T0),
            Adoption::Refused(_)
        ));
    }

    #[test]
    fn repeated_detections_of_one_target_keep_a_handful_of_claims() {
        // R26-05: the review stored 262 145 claims for one address; repeats are coalesced now.
        // The bound is checked on every step: a table that keeps every claim fails at the
        // ninth, instead of slowing down quadratically until the suite times out (13 mutants
        // timed out here in the sweep of 2026-10-07).
        let mut t = table(1, 64);
        for i in 0..20_000u64 {
            t.add_local(ip("203.0.113.95"), ClaimKind::Detector, "x", T0 + i * 10)
                .unwrap();
            assert!(
                t.claims.len() <= 8,
                "{} claims for one target after {} detections",
                t.claims.len(),
                i + 1
            );
        }
        assert!(t.is_blocked(ip("203.0.113.95")));
        // The claims it replaced are taken back, so peers drop them too.
        let (shared, own_retracted) = t.snapshot(T0 + 200_000 * S / 1000);
        assert_eq!(shared.len(), 1);
        assert!(own_retracted.len() + 1 >= t.claims.len());
    }

    /// ADR-0017: a wall-clock step moves neither a block the node holds nor the lease of a
    /// peer's block it enforces; they end after their length in real (table) time.
    #[test]
    fn a_wall_clock_step_does_not_move_held_blocks() {
        let hour = 3600 * S;
        for step in [hour as i64, -(hour as i64)] {
            let mut t = table(1, 64);
            let own = ip("203.0.113.120");
            let peer = ip("203.0.113.121");
            t.add_local(own, ClaimKind::Detector, "x", T0).unwrap();
            let mut c = peer_claim(2, "203.0.113.121", T0);
            c.expires_ms = Some(T0 + 60 * S);
            assert_eq!(t.adopt(c, true, T0), Adoption::Enforced);
            t.set_clock_offset(step);
            t.tick(T0 + 59 * S);
            assert!(
                t.is_blocked(own) && t.is_blocked(peer),
                "step {step}: still in force"
            );
            t.tick(T0 + 61 * S);
            assert!(
                !t.is_blocked(own) && !t.is_blocked(peer),
                "step {step}: ended on time"
            );
        }
    }

    /// After a step, times entering the table are converted: a peer's claim ending 60 s from
    /// the (new) wall clock lasts 60 s here, and this node's new claims carry wall-clock times.
    #[test]
    fn after_a_step_claims_are_converted_at_the_edges() {
        let d = 3600 * S;
        let mut t = table(1, 64);
        t.set_clock_offset(d as i64);
        let mut c = peer_claim(2, "203.0.113.122", T0 + d);
        c.expires_ms = Some(T0 + d + 60 * S);
        assert_eq!(t.adopt(c, true, T0), Adoption::Enforced);
        let added = t
            .add_local(ip("203.0.113.123"), ClaimKind::Detector, "x", T0)
            .unwrap();
        assert_eq!(added.claim.issued_ms, T0 + d);
        assert_eq!(added.claim.expires_ms, Some(T0 + d + 60 * S));
        assert_eq!(added.ttl, Some(Duration::from_secs(60)));
        t.tick(T0 + 59 * S);
        assert!(t.is_blocked(ip("203.0.113.122")) && t.is_blocked(ip("203.0.113.123")));
        t.tick(T0 + 61 * S);
        assert!(!t.is_blocked(ip("203.0.113.122")) && !t.is_blocked(ip("203.0.113.123")));
    }

    /// The state file is on the wall clock: saved under one offset and restored under the same
    /// wall time, a lift and a remembered event keep their meaning.
    #[test]
    fn persisted_times_are_wall_clock() {
        let d = 3600 * S;
        let mut t = table(1, 64);
        t.set_clock_offset(d as i64);
        assert!(t.first_sighting("ids", "e1", T0));
        t.add_local(ip("203.0.113.124"), ClaimKind::Detector, "x", T0)
            .unwrap();
        t.lift(ip("203.0.113.124"), T0 + S).unwrap();
        let state = t.take_persisted(T0 + S);
        assert_eq!(
            state.events.first().map(|(_, seen)| *seen),
            Some(T0 + d),
            "event time saved as wall clock"
        );
        assert!(state
            .operator_lifts
            .iter()
            .all(|(_, f)| *f == Some(T0 + d + 60 * S)));
        // A restart: the table clock is anchored to the wall clock again (offset 0).
        let mut r = table(1, 64);
        r.restore(state, |_| true, T0 + d + 2 * S);
        assert!(
            !r.first_sighting("ids", "e1", T0 + d + 2 * S),
            "still a duplicate"
        );
        assert!(!r.is_blocked(ip("203.0.113.124")), "the lift holds");
    }

    /// CANDIDATE (round 8, ADR-0017): a restore converts the wall-clock state file with offset
    /// 0, trusting the wall clock at the start. A node that starts Δ behind (no RTC, NTP steps
    /// it forward later: the case ADR-0017 names) restores its own claims Δ past their signed
    /// end, and the forward step does not shorten them (held ends keep their length). Peers
    /// drop the claim at its signed end; this node keeps it in XDP and FlowSpec for Δ more.
    #[test]
    fn a_restore_under_a_clock_behind_does_not_outlast_the_signed_end() {
        let hour = 3600 * S;
        let target = ip("203.0.113.150");
        let mut t = table(1, 64);
        let added = t.add_local(target, ClaimKind::Detector, "x", T0).unwrap();
        assert_eq!(
            added.claim.expires_ms,
            Some(T0 + 60 * S),
            "a 60 s block, signed"
        );
        let state = t.take_persisted(T0 + S);
        // Restart at true time T0 + 2 s on a wall clock that reads an hour earlier.
        let behind = T0 + 2 * S - hour;
        let mut r = table(1, 64);
        r.restore(state, |_| true, behind);
        assert!(r.is_blocked(target), "restored");
        // NTP steps the wall clock to the true time; the tick takes the new offset.
        r.set_clock_offset(hour as i64);
        // True time T0 + 180 s: two minutes past the signed end.
        let now = behind + 178 * S;
        r.tick(now);
        assert!(
            !r.is_blocked(target),
            "a restored claim blocks past its signed end by the clock error at the start"
        );
    }

    /// A state file holds only this node's own dynamic claims; a peer's claim or a static one
    /// found in it is refused at restore, each on its own (either alone is enough).
    #[test]
    fn a_restore_refuses_a_peers_claim_and_a_static_one() {
        let mut t = table(1, 64);
        let own_static = t
            .add_local(ip("198.51.100.20"), ClaimKind::Static, "--block", T0)
            .unwrap()
            .claim;
        let mut peers = peer_claim(2, "203.0.113.152", T0);
        peers.expires_ms = Some(T0 + 600 * S);
        for claim in [own_static, peers] {
            let mut r = table(1, 64);
            let state = Persisted {
                claims: vec![claim],
                saved_ms: Some(T0),
                ..Persisted::default()
            };
            assert_eq!(r.restore(state, |_| true, T0 + S), (0, 1));
        }
    }

    /// The bound only shortens: a restart on a right clock keeps the signed end, and a file
    /// written before `saved_ms` existed is restored by its signed ends as before. A peer's
    /// saved lease end is bounded like an own claim.
    #[test]
    fn a_restore_bounds_ends_by_what_they_had_left_when_saved() {
        let target = ip("203.0.113.151");
        let mut t = table(1, 64);
        t.add_local(target, ClaimKind::Detector, "x", T0).unwrap();
        let state = t.take_persisted(T0 + S);
        assert_eq!(state.saved_ms, Some(T0 + S), "the write time is wall-clock");
        for (saved, restart, end) in [
            (Some(T0 + S), T0 + 30 * S, T0 + 60 * S), // right clock: the signed end
            (None, T0 + 30 * S - 3600 * S, T0 + 60 * S), // no write time: as before
            (
                Some(T0 + S),
                T0 + 30 * S - 3600 * S,
                T0 + 30 * S - 3600 * S + 59 * S,
            ),
        ] {
            let mut r = table(1, 64);
            let state = Persisted {
                saved_ms: saved,
                peer_ends: vec![("peer".to_string(), T0 + 60 * S, Some(T0 + 60 * S))],
                ..t.take_persisted(T0 + S)
            };
            r.restore(state, |_| true, restart);
            r.tick(end - 1);
            assert!(r.is_blocked(target), "still held before {end}");
            assert_eq!(r.lease_ends.get("peer").map(|e| e.0), Some(end));
            r.tick(end);
            assert!(!r.is_blocked(target), "ended at {end}");
        }
    }

    /// Observe mode (ADR-0018): the node's own claims leave its snapshot and its digest, so no
    /// peer gets them and a peer that has them drops them at the next repair; peers' claims
    /// are still reported as known.
    #[test]
    fn a_node_that_does_not_share_offers_none_of_its_claims() {
        let mut t = table(1, 64);
        let empty = t.digest(T0);
        t.add_local(ip("203.0.113.140"), ClaimKind::Detector, "x", T0)
            .unwrap();
        let mut c = peer_claim(2, "203.0.113.141", T0);
        c.expires_ms = Some(T0 + 600 * S);
        t.adopt(c, true, T0);
        assert_eq!(t.snapshot(T0).0.len(), 1);
        let peers_view = t.digest_of(2, T0);
        t.set_share_own(false);
        assert!(t.snapshot(T0).0.is_empty(), "no own claim in the snapshot");
        assert_eq!(t.digest(T0), empty, "the digest is that of no claims");
        assert_eq!(
            t.digest_of(2, T0),
            peers_view,
            "peers' claims are unaffected"
        );
        assert!(
            t.is_blocked(ip("203.0.113.140")),
            "the local decision stands"
        );
    }

    /// Fills the table's known claims to MAX_KNOWN_CLAIMS (live own detector claims).
    fn fill_known_claims(t: &mut BlockTable<FakeLists>) {
        for i in 0..MAX_KNOWN_CLAIMS as u32 {
            let target = format!("10.{}.{}.{}", i >> 16, (i >> 8) & 255, i & 255);
            t.claims.insert(
                format!("{:064x}", i),
                Held {
                    claim: Claim {
                        issuer: 1,
                        kind: ClaimKind::Detector,
                        target: target.clone(),
                        issued_ms: T0,
                        expires_ms: Some(T0 + 60 * S),
                        reason: String::new(),
                    },
                    net: ip(&target),
                    until_ms: Some(T0 + 60 * S),
                    end_local: Some(T0 + 60 * S),
                    allowed: true,
                    in_quota: true,
                    ended: false,
                },
            );
        }
    }

    #[test]
    fn local_claims_respect_the_known_claims_cap() {
        let mut t = table(1, 64);
        fill_known_claims(&mut t);
        assert_eq!(
            t.add_local(ip("203.0.113.96"), ClaimKind::Detector, "x", T0)
                .err(),
            Some("too many known claims")
        );
    }

    /// Review 2026-10-05 (detector path): a detection refused at the known-claims cap left the
    /// event remembered (a resend after capacity freed was answered as a duplicate and never
    /// acted on) and a strike counted (the next real block of that target got an escalated
    /// TTL). A refusal changes no state.
    #[test]
    fn a_detection_refused_at_capacity_leaves_no_event_and_no_strike() {
        let mut t = table(1, 64);
        fill_known_claims(&mut t);
        let target = ip("203.0.113.97");
        assert!(matches!(
            t.detect(target, "ids", T0, Some(("ids", "e1")), None),
            Detected::Refused("too many known claims")
        ));
        assert_eq!(
            t.strike_memory().0,
            0,
            "no strike for a block that did not happen"
        );
        // Capacity frees; the resend of the same event is decided afresh.
        let freed = t.claims.keys().next().cloned().unwrap();
        t.claims.remove(&freed);
        let added = match t.detect(target, "ids", T0 + S, Some(("ids", "e1")), None) {
            Detected::Added(added) => added,
            Detected::Duplicate => panic!("the refused event was remembered as handled"),
            Detected::Refused(why) => panic!("still refused: {}", why),
        };
        assert!(added.new);
        assert_eq!(
            added.ttl,
            Some(Duration::from_secs(60)),
            "the first strike's TTL, not the second's"
        );
        // Acted on now: the same event again is a duplicate.
        assert!(matches!(
            t.detect(target, "ids", T0 + 2 * S, Some(("ids", "e1")), None),
            Detected::Duplicate
        ));
    }

    /// A claim ends at its exact end (cf. an_enforced_peer_claim_ends_at_its_exact_end): a
    /// retraction at that instant finds nothing standing to take back (NODE-R5 boundary).
    #[test]
    fn a_retraction_at_the_claims_exact_end_finds_nothing_standing() {
        let mut t = table(1, 64);
        let claim = signal(&mut t, "crowdsec", "A", "203.0.113.9", T0, Some(60))
            .unwrap()
            .claim;
        let out = t.retract_detection("crowdsec", "A", ip("203.0.113.9"), T0 + 60 * S);
        assert_eq!(out.label(), "not_holding");
        assert!(!t.retractions.contains_key(&claim.id()));
    }

    /// Another reason that ends exactly when the longest own claim ends leaves the block as it
    /// is: still held, not shortened to the same end (NODE-R4 boundary).
    #[test]
    fn a_remaining_reason_with_the_same_end_keeps_the_block_unchanged() {
        let mut t = table(1, 64);
        signal(&mut t, "suricata", "B", "203.0.113.9", T0, Some(60)).unwrap();
        signal(&mut t, "crowdsec", "A", "203.0.113.9", T0, Some(60)).unwrap();
        let out = t.retract_detection("crowdsec", "A", ip("203.0.113.9"), T0 + S);
        assert_eq!(out.label(), "still_held");
        assert!(t.is_blocked(ip("203.0.113.9")));
    }

    /// A detection after a retraction of a byte-identical claim in the same millisecond is a
    /// new claim in force, not one born retracted (NODE-D1).
    #[test]
    fn a_detection_after_a_same_instant_retraction_is_enforced() {
        let mut t = table(1, 64);
        let a = signal(&mut t, "crowdsec", "A", "203.0.113.9", T0, Some(60)).unwrap();
        assert!(lifted(&t.retract_detection(
            "crowdsec",
            "A",
            ip("203.0.113.9"),
            T0
        )));
        let b = signal(&mut t, "crowdsec", "B", "203.0.113.9", T0, Some(60)).unwrap();
        assert!(b.new && b.applied.is_ok());
        assert_ne!(
            b.claim.id(),
            a.claim.id(),
            "B reused the id A was retracted under"
        );
        assert!(
            t.is_blocked(ip("203.0.113.9")),
            "an added detection left its target unblocked"
        );
    }

    /// The wall clock stepped back by just the time since a claim was signed: a later claim with the same
    /// lifetime would have that claim's bytes, and be taken back as the one it outlasts (NODE-D1, ADR-0017).
    #[test]
    fn a_claim_signed_at_the_wall_time_of_a_held_one_is_another_claim() {
        let mut t = table(1, 64);
        let a = signal(&mut t, "crowdsec", "A", "203.0.113.9", T0, Some(40)).unwrap();
        t.set_clock_offset(-(10 * S as i64));
        let b = signal(
            &mut t,
            "crowdsec",
            "B",
            "203.0.113.9",
            T0 + 10 * S,
            Some(40),
        )
        .unwrap();
        assert!(b.new && b.applied.is_ok());
        assert_ne!(b.claim.id(), a.claim.id(), "B has the id A is held under");
        assert!(t.is_blocked(ip("203.0.113.9")), "B took its own block back");
        t.tick(T0 + 45 * S);
        assert!(t.is_blocked(ip("203.0.113.9")), "B ended with A");
    }

    /// At the last times there are, where no later one can tell two claims apart, a detection after a retracted
    /// one is still another claim, and is found at all (NODE-D1).
    #[test]
    fn a_detection_at_the_last_time_after_retracted_ones_is_enforced() {
        let (mut t, at) = (table(1, 64), u64::MAX - 1);
        let mut seen = HashSet::new();
        for event in ["A", "B", "C", "D"] {
            let b = signal(&mut t, "crowdsec", event, "203.0.113.9", at, Some(60)).unwrap();
            assert!(b.new && b.applied.is_ok());
            assert!(
                seen.insert(b.claim.id()),
                "{event} has the id of an older one"
            );
            assert!(t.is_blocked(ip("203.0.113.9")));
            assert!(lifted(&t.retract_detection(
                "crowdsec",
                event,
                ip("203.0.113.9"),
                at
            )));
        }
    }

    /// The same with a permanent policy (no strikes): any two decisions with one reason in one
    /// millisecond are byte-identical (NODE-D1).
    #[test]
    fn a_permanent_redetection_after_a_same_instant_retraction_is_enforced() {
        let mut t = BlockTable::with_lists(
            FakeLists {
                nets: HashSet::new(),
                capacity: 64,
                fail_delete: false,
                deletes: 0,
                hits: HashMap::new(),
            },
            TtlPolicy {
                base: Duration::ZERO,
                max: Duration::ZERO,
            },
            1,
        );
        signal(&mut t, "crowdsec", "A", "203.0.113.9", T0, None).unwrap();
        assert!(lifted(&t.retract_detection(
            "crowdsec",
            "A",
            ip("203.0.113.9"),
            T0
        )));
        assert!(
            signal(&mut t, "crowdsec", "B", "203.0.113.9", T0, None)
                .unwrap()
                .new
        );
        assert!(
            t.is_blocked(ip("203.0.113.9")),
            "a permanent detection left its target unblocked"
        );
    }

    /// Retracting the longer of two reasons shortens the block to the remaining reason's end:
    /// the target stays blocked until then, and is released after (NODE-R4).
    #[test]
    fn a_shortened_block_stays_blocked_until_the_remaining_reason_ends() {
        let mut t = table(1, 64);
        signal(&mut t, "suricata", "B", "203.0.113.9", T0, Some(60)).unwrap();
        signal(&mut t, "crowdsec", "A", "203.0.113.9", T0, Some(600)).unwrap();
        let out = t.retract_detection("crowdsec", "A", ip("203.0.113.9"), T0);
        assert_eq!(out.label(), "shortened");
        assert!(
            t.is_blocked(ip("203.0.113.9")),
            "reported shortened, yet no longer blocked"
        );
        t.tick(T0 + 61 * S);
        assert!(
            !t.is_blocked(ip("203.0.113.9")),
            "the shortened block outlived its reason"
        );
    }

    #[test]
    fn a_failing_target_does_not_starve_the_others_and_retries_are_bounded() {
        // R26-06: 300 peer claims end locally while deletes fail; later ticks do bounded work.
        let mut peer = BlockTable::with_lists(
            FakeLists {
                nets: HashSet::new(),
                capacity: 1024,
                fail_delete: false,
                deletes: 0,
                hits: HashMap::new(),
            },
            TtlPolicy {
                base: Duration::ZERO,
                max: Duration::ZERO,
            },
            2,
        );
        let mut n1 = table(1, 1024);
        for i in 0..300u32 {
            let c = detect(&mut peer, &format!("10.9.{}.{}", i / 256, i % 256), T0);
            n1.adopt(c, true, T0);
        }
        n1.lists.fail_delete = true;
        n1.tick(T0 + ms(POLICY.max) + S); // local ends: 300 first attempts, all fail
        assert_eq!(n1.pending(), 300);
        n1.lists.deletes = 0;
        n1.tick(T0 + ms(POLICY.max) + 2 * S);
        assert_eq!(
            n1.lists.deletes, MAX_RETRIES_PER_TICK,
            "retries bounded per tick"
        );
        n1.tick(T0 + ms(POLICY.max) + 3 * S);
        n1.lists.fail_delete = false;
        n1.tick(T0 + ms(POLICY.max) + 4 * S);
        n1.tick(T0 + ms(POLICY.max) + 5 * S);
        assert_eq!(n1.pending(), 0, "every target made progress");
        assert_eq!(n1.active(), 0);
    }

    /// The time of the kernel's map operations is kept apart, and handed out once.
    #[test]
    fn the_kernels_time_is_kept_until_it_is_taken() {
        let mut t = table(1, 1024);
        assert_eq!(t.take_kernel_time(), Duration::ZERO);
        for i in 0..1024u32 {
            let net = format!("10.8.{}.{}", i / 256, i % 256);
            signal(&mut t, "ids", &net, &net, T0, Some(60)).unwrap();
        }
        assert_eq!(t.active(), 1024);
        assert!(t.take_kernel_time() > Duration::ZERO);
        assert_eq!(t.take_kernel_time(), Duration::ZERO, "taken once");
    }

    /// The blocks of a full table end while as many live claims wait for room: each tick gives what
    /// it frees to them, and the table is full again as soon as the last ended block is gone. At
    /// 256 a tick it held 768 of them then.
    #[test]
    fn room_freed_in_a_full_table_goes_to_the_claims_that_wait_for_it() {
        const FULL: usize = 2 * MAX_TICK_SETTLES;
        let mut t = table(1, FULL);
        let at = |i: usize| format!("10.{}.{}.{}", i >> 16, (i >> 8) & 255, i & 255);
        for i in 0..2 * FULL {
            let ttl = if i < FULL { 60 } else { 600 };
            let _ = signal(&mut t, "ids", &format!("e{i}"), &at(i), T0, Some(ttl));
        }
        assert_eq!((t.active(), t.pending()), (FULL, FULL));
        let lives = |t: &BlockTable<FakeLists>| {
            (FULL..2 * FULL)
                .filter(|i| t.is_blocked(ip(&at(*i))))
                .count()
        };
        t.tick(T0 + 61 * S);
        assert_eq!(
            lives(&t),
            MAX_TICK_SETTLES,
            "the first tick's room is taken in it"
        );
        t.tick(T0 + 62 * S);
        t.tick(T0 + 63 * S);
        assert_eq!((lives(&t), t.pending()), (FULL, 0));
    }

    /// However much room there is, one tick tries at most MAX_TICK_SETTLES of those that wait.
    #[test]
    fn a_tick_takes_in_at_most_its_budget_of_waiting_claims() {
        let mut t = table(1, 0);
        for i in 0..MAX_TICK_SETTLES + 10 {
            let at = format!("10.0.{}.{}", i >> 8, i & 255);
            let _ = signal(&mut t, "ids", &at, &at, T0, Some(600));
        }
        assert_eq!((t.active(), t.pending()), (0, MAX_TICK_SETTLES + 10));
        t.lists.capacity = 2 * MAX_TICK_SETTLES;
        t.tick(T0 + S);
        assert_eq!((t.active(), t.pending()), (MAX_TICK_SETTLES, 10));
        t.tick(T0 + 2 * S);
        assert_eq!(t.pending(), 0);
    }

    /// Removals that failed and can now succeed wait while the tick's own removals fill the room
    /// for outcomes: what each block did is kept.
    #[test]
    fn retried_removals_wait_for_room_for_their_outcomes() {
        let mut t = table(1, 2 * MAX_TICK_SETTLES);
        for i in 0..2 * MAX_TICK_SETTLES {
            let at = format!("10.0.{}.{}", i >> 8, i & 255);
            let ttl = if i < MAX_TICK_SETTLES { 60 } else { 70 };
            signal(&mut t, "ids", &at, &at, T0, Some(ttl)).unwrap();
        }
        t.lists.fail_delete = true;
        t.tick(T0 + 61 * S);
        assert_eq!(t.pending(), MAX_TICK_SETTLES, "none could be removed");
        t.lists.fail_delete = false;
        t.tick(T0 + 71 * S);
        let (kept, lost) = t.take_outcomes();
        assert_eq!(
            (kept.len(), lost, t.active()),
            (MAX_OUTCOMES, 0, MAX_TICK_SETTLES)
        );
        t.tick(T0 + 72 * S);
        let (kept, lost) = t.take_outcomes();
        assert_eq!((kept.len(), lost, t.active()), (MAX_OUTCOMES, 0, 0));
    }

    /// Waiting claims that ended are settled by the mass-expiry pacer and leave their places in the
    /// retry queue: those places take none of a tick's tries from the live claims behind them.
    #[test]
    fn places_of_ended_claims_in_the_retry_queue_do_not_hold_up_the_live_ones() {
        const FULL: usize = MAX_TICK_SETTLES;
        let mut t = table(1, FULL);
        let at = |i: usize| format!("10.{}.{}.{}", i >> 16, (i >> 8) & 255, i & 255);
        // In force; then waiting, in this order: live, three ticks' worth that end early, live.
        let live = |i: usize| (FULL..FULL + 1024).contains(&i) || i >= FULL + 1024 + 3 * FULL;
        let all = 5 * FULL;
        for i in 0..all {
            let ttl = match i {
                _ if i < FULL => 60,
                _ if live(i) => 600,
                _ => 30,
            };
            let _ = signal(&mut t, "ids", &format!("e{i}"), &at(i), T0, Some(ttl));
        }
        assert_eq!((t.active(), t.pending()), (FULL, 4 * FULL));
        for s in 31..34 {
            t.tick(T0 + s * S); // the map is full: 256 live ones fail, and the ended are settled
        }
        assert_eq!((t.active(), t.pending()), (FULL, FULL));
        t.tick(T0 + 61 * S);
        let lives = (0..all)
            .filter(|i| live(*i) && t.is_blocked(ip(&at(*i))))
            .count();
        assert_eq!((lives, t.pending()), (FULL, 0));
    }

    /// Waiting claims that end in the tick that frees the table, more than the pacer settles in it,
    /// take none of its tries either: the live ones behind them fill the table at once. So do those of
    /// which one claim ended, held by the pacer too, while another still stands.
    #[test]
    fn claims_that_end_while_they_wait_leave_the_freed_room_to_the_live_ones() {
        const FULL: usize = MAX_TICK_SETTLES;
        let mut t = table(1, FULL);
        let at = |i: usize| format!("10.{}.{}.{}", i >> 16, (i >> 8) & 255, i & 255);
        // In force, then three ticks' worth that wait, all ending together; then as many live ones.
        for i in 0..5 * FULL {
            let ttl = if i < 4 * FULL { 60 } else { 600 };
            let _ = signal(&mut t, "ids", &format!("e{i}"), &at(i), T0, Some(ttl));
            if i >= 4 * FULL && i % 2 == 0 {
                let _ = signal(&mut t, "ids", &format!("f{i}"), &at(i), T0, Some(60));
            }
        }
        assert_eq!((t.active(), t.pending()), (FULL, 4 * FULL));
        t.tick(T0 + 61 * S);
        let live = |t: &BlockTable<FakeLists>| {
            (4 * FULL..5 * FULL)
                .filter(|i| t.is_blocked(ip(&at(*i))))
                .count()
        };
        assert_eq!((live(&t), t.active()), (FULL, FULL));
        assert_eq!(t.pending(), 3 * FULL, "the pacer has yet to settle them");
        for s in 62..65 {
            t.tick(T0 + s * S);
        }
        assert_eq!((live(&t), t.pending()), (FULL, 0));
        assert!(t.retry.is_empty() && t.queued.is_empty());
    }

    /// `n` claims of `issuer` that end at `end`, held without their enforcement.
    fn hold_until(t: &mut BlockTable<FakeLists>, issuer: u64, n: usize, end: u64) {
        for i in 0..n {
            let net = std::net::Ipv4Addr::from(0x0a00_0000u32 + i as u32).to_string();
            let held = Held {
                claim: peer_claim(issuer, &net, T0),
                net: ip(&net),
                until_ms: Some(end),
                end_local: Some(end),
                allowed: true,
                in_quota: issuer == t.node_id,
                ended: false,
            };
            t.insert_held(format!("{issuer}-{end}-{i}"), held);
        }
    }

    /// A claim whose end a tick has seen, its turn to be forgotten not come.
    fn leave_dead(t: &mut BlockTable<FakeLists>, id: &ClaimId) {
        let mut h = t.forget_held(id).unwrap();
        h.bury();
        t.insert_held(id.clone(), h);
    }

    /// Every claim a node can know ends at once: no tick forgets more than its part, and from the
    /// first on none of them counts, so this node and its peers have all their room back.
    #[test]
    fn claims_that_end_together_are_forgotten_over_ticks_and_leave_their_room_at_once() {
        let mut t = table(1, 64);
        hold_until(&mut t, 1, OWN_RESERVE, T0 + 60 * S);
        hold_until(&mut t, 2, MAX_KNOWN_CLAIMS - OWN_RESERVE, T0 + 60 * S);
        assert_eq!(t.known(), MAX_KNOWN_CLAIMS);
        assert_eq!(t.no_room_for(2), Some(TOO_MANY_CLAIMS));
        t.take_persisted(T0);
        let ticks = MAX_KNOWN_CLAIMS / MAX_TICK_FORGETS;
        for done in 1..=ticks {
            t.tick(T0 + (59 + done as u64) * S);
            let left = MAX_KNOWN_CLAIMS - done * MAX_TICK_FORGETS;
            assert_eq!((t.claims.len(), t.dead, t.known()), (left, left, 0));
            assert!(t.known_by_issuer.is_empty() && t.no_room_for(2).is_none());
            assert_eq!(t.dirty(), done == 1, "the state changes when they end");
            t.take_persisted(T0 + 60 * S);
        }
        assert!(t.by_target.is_empty());
    }

    /// A table whose memory ended claims still fill takes new ones as if they were gone: they make
    /// the place, a tick's part at a time, and the table stays within MAX_KNOWN_CLAIMS.
    #[test]
    fn a_table_full_of_ended_claims_takes_new_ones_at_once_within_its_bound() {
        let mut t = table(1, 64);
        hold_until(&mut t, 2, MAX_KNOWN_CLAIMS, T0 + 60 * S);
        let now = T0 + 60 * S;
        t.tick(now);
        hold_until(&mut t, 3, MAX_TICK_FORGETS - 1, T0 + 600 * S);
        assert_eq!(t.claims.len(), MAX_KNOWN_CLAIMS - 1);
        for (id, ttl) in [("a", 60), ("b", 600)] {
            signal(&mut t, "ids", id, "203.0.113.70", now, Some(ttl)).unwrap();
            let len = if id == "a" {
                MAX_KNOWN_CLAIMS
            } else {
                // Its first claim is taken back for the longer one, after the table made room.
                MAX_KNOWN_CLAIMS - MAX_TICK_SETTLES
            };
            assert_eq!(t.claims.len(), len);
        }
        assert_eq!(
            t.adopt(peer_claim(2, "203.0.113.71", T0), true, now),
            Adoption::Enforced
        );
        // A shorter claim needs a place beside the one it replaces.
        hold_until(&mut t, 4, MAX_TICK_SETTLES - 1, T0 + 600 * S);
        assert_eq!(t.claims.len(), MAX_KNOWN_CLAIMS);
        let out = t.retract_detection("ids", "b", ip("203.0.113.70"), now + S);
        assert!(
            matches!(
                &out,
                DetectorRetraction::Lifted {
                    reissued: Some(_),
                    ..
                }
            ),
            "{out:?}"
        );
        assert!(t.is_blocked(ip("203.0.113.70")), "the shorter reason holds");
        assert!(t.claims.len() < MAX_KNOWN_CLAIMS);
    }

    /// The state file holds this node's claims: the end of one changes it, that of a peer's does not.
    #[test]
    fn only_the_end_of_an_own_claim_changes_the_state_file() {
        let mut t = table(1, 64);
        hold_until(&mut t, 2, 1, T0 + 60 * S);
        hold_until(&mut t, 1, 1, T0 + 120 * S);
        t.take_persisted(T0);
        t.tick(T0 + 60 * S);
        assert_eq!((t.claims.len(), t.dirty()), (1, false));
        t.tick(T0 + 120 * S);
        assert_eq!((t.claims.len(), t.dirty()), (0, true));
    }

    /// An ended claim waiting to be forgotten is answered as one already forgotten.
    #[test]
    fn an_ended_claim_still_held_is_answered_as_a_forgotten_one() {
        let mut t = table(1, 64);
        let mut c = peer_claim(2, "203.0.113.72", T0);
        c.expires_ms = Some(T0 + 60 * S);
        assert_eq!(t.adopt(c.clone(), true, T0), Adoption::Enforced);
        leave_dead(&mut t, &c.id());
        assert_eq!((t.dead, t.known(), t.known_of(2)), (1, 0, 0));
        let now = T0 + 61 * S;
        t.settle(vec![ip("203.0.113.72")], now);
        // No operator's flush spends a record on it.
        assert_eq!(t.flush_all(now).1, Lifted::default());
        assert!(t.retractions.is_empty());
        assert_eq!(
            t.adopt(c.clone(), true, now),
            Adoption::Refused("expired"),
            "not known"
        );
        // The wall clock steps back to before its end: held and enforced again.
        t.set_clock_offset(-(60 * S as i64));
        assert_eq!(t.adopt(c.clone(), true, now), Adoption::Enforced);
        assert_eq!((t.dead, t.known(), t.known_of(2)), (0, 1, 1));
        // Its issuer's retraction is remembered as long as that of a claim never seen.
        leave_dead(&mut t, &c.id());
        t.retract(2, &[c.id()], now);
        assert_eq!(
            t.retractions.get(&c.id()).unwrap().forget_ms,
            Some(now + ms(POLICY.max))
        );
        assert_eq!((t.claims.len(), t.dead), (0, 0));
    }

    #[test]
    fn a_capped_peer_claim_gets_no_new_lease_after_a_restart() {
        // R26-07: the review replayed the same never-expiring claim after a restart and it was
        // enforced again for another max. The lease end is kept across restarts.
        let mut peer = BlockTable::with_lists(
            FakeLists {
                nets: HashSet::new(),
                capacity: 8,
                fail_delete: false,
                deletes: 0,
                hits: HashMap::new(),
            },
            TtlPolicy {
                base: Duration::ZERO,
                max: Duration::ZERO,
            },
            2,
        );
        let forever = detect(&mut peer, "203.0.113.97", T0);
        let mut n1 = table(1, 64);
        assert_eq!(n1.adopt(forever.clone(), true, T0), Adoption::Enforced);
        let after = T0 + ms(POLICY.max) + S;
        n1.tick(after);
        assert!(!n1.is_blocked(ip("203.0.113.97")));
        let mut restarted = table(1, 64);
        restarted.restore(n1.take_persisted(after), |_| true, after);
        assert_eq!(
            restarted.adopt(forever, true, after),
            Adoption::Held("expired")
        );
        assert!(
            !restarted.is_blocked(ip("203.0.113.97")),
            "a new lease after the restart"
        );
    }

    /// The same node after a restart: a new table restored from the state file at `now`.
    fn restarted(mut t: BlockTable<FakeLists>, now: u64) -> BlockTable<FakeLists> {
        let mut r = table(1, 64);
        r.restore(t.take_persisted(now), |_| true, now);
        r
    }

    /// ADR-0003, R26-07: a peer claim capped here is dropped at its own end, and a wall-clock
    /// step back makes a resent copy live again for the length of the step. Within FORGET_GRACE
    /// the copy finds the lease it already used, with or without a restart in between.
    #[test]
    fn a_used_lease_is_not_renewed_by_a_step_back_within_forget_grace_and_a_resend() {
        for restart in [false, true] {
            let mut t = table(1, 64);
            let target = ip("203.0.113.125");
            let end = T0 + 3600 * S;
            let mut c = peer_claim(2, "203.0.113.125", T0);
            c.expires_ms = Some(end);
            assert_eq!(t.adopt(c.clone(), true, T0), Adoption::Enforced);
            t.tick(T0 + ms(POLICY.max) + S);
            assert!(!t.is_blocked(target), "restart {restart}: the lease ended");
            t.tick(end + S);
            assert!(
                !t.claims.contains_key(&c.id()),
                "the claim is dropped at its end"
            );
            if restart {
                t = restarted(t, end + S);
            }
            t.set_clock_offset(-50_000);
            let again = t.adopt(c, true, end + 2 * S);
            assert!(
                !t.is_blocked(target),
                "restart {restart}: a second lease ({again:?})"
            );
            assert_eq!(again, Adoption::Held("expired"));
        }
    }

    /// A peer's retraction is not saved here, so the lease record of the claim it took back is
    /// what still caps a copy resent after a restart (Codex finding 86291d96 on #76).
    #[test]
    fn a_peer_claim_its_issuer_took_back_gets_no_second_lease_after_a_restart() {
        let mut t = table(1, 64);
        let target = ip("203.0.113.126");
        let mut c = peer_claim(2, "203.0.113.126", T0);
        c.expires_ms = Some(T0 + 3600 * S);
        assert_eq!(t.adopt(c.clone(), true, T0), Adoption::Enforced);
        t.retract(2, &[c.id()], T0 + S);
        assert!(!t.is_blocked(target));
        let mut t = restarted(t, T0 + 2 * S);
        let later = T0 + ms(POLICY.max) + S;
        let again = t.adopt(c, true, later);
        assert!(
            !t.is_blocked(target),
            "a second lease past the first cap after a restart ({again:?})"
        );
        assert_eq!(again, Adoption::Held("expired"));
    }

    /// A lease record's end moves earlier with a shorter cap, and the change is saved (the
    /// table is dirty); a later, longer cap leaves it where it is (`common::lease`).
    #[test]
    fn a_lease_record_moves_only_earlier_and_is_saved_when_it_does() {
        let mut t = table(1, 64);
        let id: ClaimId = "lease-record".into();
        t.record_lease(&id, T0 + 600 * S, None);
        t.dirty = false;
        t.record_lease(&id, T0 + 400 * S, None);
        assert_eq!(
            t.lease_ends.get(&id).map(|(end, _)| *end),
            Some(T0 + 400 * S)
        );
        assert!(t.dirty, "a record moved earlier is saved");
        t.dirty = false;
        t.record_lease(&id, T0 + 500 * S, None);
        assert_eq!(
            t.lease_ends.get(&id).map(|(end, _)| *end),
            Some(T0 + 400 * S)
        );
        assert!(!t.dirty, "an unchanged record is not rewritten");
    }

    /// ADR-0003 ( "Заявка піра діє тут не довше --peer-max-ttl, рахуючи від моменту,
    /// коли почала діяти"; LEASE-C1): a claim whose signed end lies just within the cap gets no
    /// lease record, so a resend after a wall-clock step back smaller than FORGET_GRACE is
    /// enforced again for the length of the step: its total effect here exceeds the cap.
    #[test]
    fn an_uncapped_peer_claim_is_not_revived_past_the_cap_by_a_small_step_back() {
        for restart in [false, true] {
            let mut t = table(1, 64);
            let target = ip("203.0.113.140");
            let end = T0 + ms(POLICY.max) - 10 * S; // 590 s, within the 600 s cap
            let mut c = peer_claim(2, "203.0.113.140", T0);
            c.expires_ms = Some(end);
            assert_eq!(t.adopt(c.clone(), true, T0), Adoption::Enforced);
            t.tick(end + S);
            assert!(!t.is_blocked(target));
            if restart {
                t = restarted(t, end + S);
            }
            t.set_clock_offset(-500_000); // 500 s back, < FORGET_GRACE
            let again = t.adopt(c, true, end + 2 * S);
            let past_cap = T0 + ms(POLICY.max) + 5 * S;
            t.tick(past_cap);
            assert!(
                !t.is_blocked(target),
                "restart {restart}: enforced {} s after it began, cap is 600 s ({again:?})",
                (past_cap - T0) / S
            );
        }
    }

    /// A peer's claim that ran out is one not held, whether a tick has buried it yet or not: taken
    /// back, by its issuer or by a peer that may not, it leaves the same record for as long; sent
    /// again after the wall clock stepped back, it takes one slot of its issuer's, not two.
    #[test]
    fn an_ended_claim_is_one_not_held_before_the_tick_too() {
        let seen = [false, true].map(|ticked| {
            let mut c = peer_claim(2, "203.0.113.141", T0);
            c.expires_ms = Some(T0 + 60 * S);
            let at = T0 + 61 * S;
            let ended = || {
                let mut t = table(1, 64);
                assert_eq!(t.adopt(c.clone(), true, T0), Adoption::Enforced);
                if ticked {
                    t.tick(at);
                }
                t
            };
            let records = [2, 3].map(|issuer| {
                let mut t = ended();
                assert_eq!(t.retract(issuer, &[c.id()], at), vec![]);
                // Its issuer's word settles the target at once; another peer's leaves it to the tick.
                let entry = t.is_blocked(ip("203.0.113.141"));
                assert_eq!(
                    entry,
                    issuer == 3 && !ticked,
                    "peer {issuer}, ticked {ticked}"
                );
                t.tick(at);
                assert!(!t.is_blocked(ip("203.0.113.141")), "after the next tick");
                let r = t.retractions.get(&c.id()).expect("a record");
                (r.by_nodes.clone(), r.forget_ms)
            });
            let mut t = ended();
            t.set_clock_offset(-(30 * S as i64));
            let again = t.adopt(c.clone(), true, at);
            t.tick(at);
            let slots = t.active_by_issuer.get(&2).copied().unwrap_or(0);
            let (known, blocked) = (t.known(), t.is_blocked(ip("203.0.113.141")));
            (records, again, slots, known, blocked)
        });
        assert_eq!(seen[0], seen[1], "before the tick, after it");
        let forget = Some(T0 + 61 * S + ms(POLICY.max));
        assert_eq!(seen[0].0, [(vec![2], forget), (vec![3], forget)]);
        assert_eq!((seen[0].2, seen[0].3), (1, 1), "slots, claims");
    }

    /// Where no record finds room any more, a peer's word on another's ended claim still leaves its
    /// target to the tick: forgotten there, the claim would leave its entry with nobody to remove it.
    #[test]
    fn a_peers_word_with_no_room_for_it_leaves_no_entry_behind() {
        let mut t = table(1, 64);
        let mut c = peer_claim(2, "203.0.113.145", T0);
        c.expires_ms = Some(T0 + 60 * S);
        assert_eq!(t.adopt(c.clone(), true, T0), Adoption::Enforced);
        let unseen: Vec<ClaimId> = (0..MAX_PEER_RETRACTIONS)
            .map(|n| format!("unseen-{n}"))
            .collect();
        let at = T0 + 61 * S;
        t.retract(3, &unseen, at);
        assert_eq!(t.retractions.len(), MAX_PEER_RETRACTIONS);
        t.retract(3, &[c.id()], at);
        t.tick(at);
        assert!(!t.is_blocked(ip("203.0.113.145")));
    }

    /// A peer's word on another peer's claim that lives moves nothing: the block stands, no record of it
    /// takes the peers' room, and where that room is full it is not counted as one dropped.
    #[test]
    fn a_word_on_anothers_live_claim_takes_no_room() {
        for full in [false, true] {
            let mut t = table(1, 64);
            let c = peer_claim(2, "203.0.113.147", T0);
            assert_eq!(t.adopt(c.clone(), true, T0), Adoption::Enforced);
            let held = if full { MAX_PEER_RETRACTIONS } else { 0 };
            let unseen: Vec<ClaimId> = (0..held).map(|n| format!("unseen-{n}")).collect();
            t.retract(3, &unseen, T0);
            assert_eq!(t.retract(3, &[c.id()], T0 + S), vec![]);
            assert!(t.is_blocked(ip("203.0.113.147")));
            assert_eq!(t.retractions.len(), held);
            assert_eq!(t.peer_retraction_overflow, [0, 0]);
        }
    }

    /// Claims that find no slot at a tick keep their turn for a later one, and one that ended while it
    /// waited takes no slot from the live one behind it, also before a tick has counted it ended.
    #[test]
    fn what_waits_keeps_its_turn_and_what_ended_waiting_takes_no_slot() {
        let ends = |target, s: u64| {
            let mut c = peer_claim(2, target, T0);
            c.expires_ms = Some(T0 + s * S);
            c
        };
        for ticks in [false, true] {
            let mut t = table(1, 64);
            one_slot(&mut t, 2, T0);
            let first = ends("203.0.113.148", 60);
            assert_eq!(t.adopt(first, true, T0), Adoption::Enforced);
            for (target, s) in [("203.0.113.149", 50), ("203.0.113.150", 500)] {
                assert_eq!(t.adopt(ends(target, s), true, T0), Adoption::Held("quota"));
            }
            let _ = t.adopt(ends("203.0.113.151", 500), false, T0);
            if ticks {
                t.tick(T0 + S);
                t.tick(T0 + 61 * S);
            } else {
                assert_eq!(t.recheck(|_| true, T0 + 61 * S), vec![]);
            }
            let blocked =
                ["149", "150", "151"].map(|n| t.is_blocked(ip(&format!("203.0.113.{n}"))));
            assert_eq!(blocked, [false, true, false], "ticks: {ticks}");
        }
    }

    /// With no room for its record, a peer's word on its own claim that ended lifts nothing and is counted
    /// as dropped, ticked or not; on one that lives, as lifted.
    #[test]
    fn a_word_with_no_room_on_ones_own_ended_claim_is_counted_as_dropped() {
        for (at, want) in [(T0 + S, [1, 0]), (T0 + 61 * S, [0, 1])] {
            for ticked in [false, true] {
                let mut t = table(1, 64);
                let mut c = peer_claim(2, "203.0.113.146", T0);
                c.expires_ms = Some(T0 + 60 * S);
                assert_eq!(t.adopt(c.clone(), true, T0), Adoption::Enforced);
                let unseen: Vec<ClaimId> = (0..MAX_PEER_RETRACTIONS)
                    .map(|n| format!("unseen-{n}"))
                    .collect();
                t.retract(3, &unseen, T0);
                if ticked {
                    t.tick(at);
                }
                t.retract(2, &[c.id()], at);
                assert_eq!(t.peer_retraction_overflow, want, "{at} {ticked}");
                t.tick(at);
                assert!(!t.is_blocked(ip("203.0.113.146")));
            }
        }
    }

    /// The same where the peer has used its whole share of known claims: the copy that ended takes no
    /// room from the claim sent again, ticked or not.
    #[test]
    fn an_ended_claim_takes_no_room_from_itself_sent_again() {
        let seen = [false, true].map(|ticked| {
            let mut t = table(1, 64);
            let mut c = peer_claim(2, "203.0.113.142", T0);
            c.expires_ms = Some(T0 + 60 * S);
            assert_eq!(t.adopt(c.clone(), true, T0), Adoption::Enforced);
            let share = Envelope {
                max_known: 1,
                ..*t.envelope(2)
            };
            assert!(t.configure_peers(share, HashMap::new(), Quorum::OFF, T0));
            if ticked {
                t.tick(T0 + 61 * S);
            }
            t.set_clock_offset(-(30 * S as i64));
            let again = t.adopt(c, true, T0 + 61 * S);
            let outcomes = t.take_outcomes().0.len();
            (again, t.known(), t.known_of(2), t.refused_count, outcomes)
        });
        assert_eq!(seen[0], seen[1], "before the tick, after it");
        assert_eq!(seen[0], (Adoption::Enforced, 1, 1, 0, 1));
    }

    /// A peer's claim whose target is protected no more blocks at once where a slot is free, also one
    /// that a claim which ran out still holds; where none is, it waits for a tick.
    #[test]
    fn a_target_no_longer_protected_is_blocked_before_the_next_tick() {
        let minute = Duration::from_secs(60);
        for (first_ends, max_ttl, blocked) in [
            (Some(T0 + 60 * S), POLICY.max, true),
            (Some(T0 + 500 * S), POLICY.max, false),
            // The local cap ends its lease here while it lives elsewhere.
            (Some(T0 + 500 * S), minute, true),
            (None, minute, true),
        ] {
            let mut t = table(1, 64);
            let one = Envelope {
                max_active: 1,
                max_ttl,
                ..*t.envelope(2)
            };
            assert!(t.configure_peers(one, HashMap::new(), Quorum::OFF, T0));
            let mut first = peer_claim(2, "203.0.113.143", T0);
            first.expires_ms = first_ends;
            assert_eq!(t.adopt(first, true, T0), Adoption::Enforced);
            let late = peer_claim(2, "203.0.113.144", T0);
            let _ = t.adopt(late, false, T0);
            assert_eq!(t.recheck(|_| true, T0 + 61 * S), vec![]);
            assert_eq!(t.is_blocked(ip("203.0.113.144")), blocked);
            assert_eq!(t.lift(ip("203.0.113.144"), T0 + 61 * S).is_ok(), blocked);
        }
    }

    /// ADR-0003: an operator lift of a peer claim is kept FORGET_GRACE past the claim's end, so
    /// a wall-clock step back within it does not bring the resent claim back. The claim ends
    /// within the cap, so no lease record holds it: the lift alone does.
    #[test]
    fn a_lift_is_not_undone_by_a_step_back_within_forget_grace() {
        for restart in [false, true] {
            let mut t = table(1, 64);
            let target = ip("203.0.113.126");
            let end = T0 + 60 * S;
            let mut c = peer_claim(2, "203.0.113.126", T0);
            c.expires_ms = Some(end);
            assert_eq!(t.adopt(c.clone(), true, T0), Adoption::Enforced);
            t.lift(target, T0 + S).unwrap();
            t.tick(end + S);
            assert!(!t.claims.contains_key(&c.id()));
            // Every enforced peer claim has a lease record; drop it so the lift alone holds
            // the resend.
            t.lease_ends.remove(&c.id());
            if restart {
                t = restarted(t, end + S);
            }
            t.set_clock_offset(-(9 * 60 * S as i64));
            let again = t.adopt(c, true, end + 2 * S);
            assert!(
                !t.is_blocked(target),
                "restart {restart}: the lift was undone ({again:?})"
            );
            assert_eq!(again, Adoption::Held("retracted"));
        }
    }

    /// ADR-0003, the documented bound: past FORGET_GRACE both records are forgotten, and a
    /// wall-clock step back longer than that makes a resent claim count again, a used lease and
    /// a lifted claim alike, with or without a restart.
    #[test]
    fn past_forget_grace_a_step_back_lets_a_resent_lease_or_lift_count_again() {
        for restart in [false, true] {
            let mut t = table(1, 64);
            let end = T0 + 3600 * S;
            let mut capped = peer_claim(2, "203.0.113.127", T0);
            capped.expires_ms = Some(end);
            let mut lifted = peer_claim(2, "203.0.113.128", end - 60 * S);
            lifted.expires_ms = Some(end);
            assert_eq!(t.adopt(capped.clone(), true, T0), Adoption::Enforced);
            assert_eq!(
                t.adopt(lifted.clone(), true, end - 60 * S),
                Adoption::Enforced
            );
            t.lift(ip("203.0.113.128"), end - 59 * S).unwrap();
            t.tick(end + ms(FORGET_GRACE) - S);
            assert!(
                t.lease_ends.contains_key(&capped.id()) && t.retractions.contains_key(&lifted.id()),
                "both records kept within FORGET_GRACE"
            );
            let now = end + ms(FORGET_GRACE);
            t.tick(now);
            assert!(t.lease_ends.is_empty() && t.retractions.is_empty());
            if restart {
                t = restarted(t, now);
            }
            t.set_clock_offset(-(11 * 60 * S as i64));
            assert_eq!(t.adopt(capped, true, now + S), Adoption::Enforced);
            assert_eq!(t.adopt(lifted, true, now + S), Adoption::Enforced);
            assert!(t.is_blocked(ip("203.0.113.127")) && t.is_blocked(ip("203.0.113.128")));
        }
    }

    /// Lease records outlive their claims but stay within MAX_KNOWN_CLAIMS: at the bound, the
    /// record of a claim no longer held whose horizon comes first is forgotten early; a held
    /// claim's record is not, even when its horizon comes first.
    #[test]
    fn lease_records_stay_bounded_by_forgetting_the_first_ended_one() {
        let mut t = table(1, 64);
        let end = T0 + 3600 * S;
        let mut held = peer_claim(2, "203.0.113.129", T0);
        held.expires_ms = Some(end);
        assert_eq!(t.adopt(held.clone(), true, T0), Adoption::Enforced);
        for i in 0..MAX_KNOWN_CLAIMS as u64 - 1 {
            t.lease_ends
                .insert(format!("ended-{i}"), (T0, Some(end + S + i)));
        }
        let mut next = peer_claim(2, "203.0.113.130", T0);
        next.expires_ms = Some(end);
        assert_eq!(t.adopt(next.clone(), true, T0), Adoption::Enforced);
        assert_eq!(t.lease_ends.len(), MAX_KNOWN_CLAIMS);
        assert!(t.lease_ends.contains_key(&held.id()) && t.lease_ends.contains_key(&next.id()));
        assert!(!t.lease_ends.contains_key("ended-0"));
        assert!(t.lease_ends.contains_key("ended-1"));
    }

    /// At the bound, the records forgotten for new ones go in horizon order, and the pass that
    /// finds them reads every record once per LEASE_ROOM_BATCH new records, not once for each
    /// (2026-12-08: a pass per record cost about a millisecond each at the bound).
    #[test]
    fn lease_records_at_the_bound_are_found_a_batch_per_pass_and_forgotten_in_order() {
        let mut t = table(1, 64);
        let end = T0 + 3600 * S;
        for i in 0..MAX_KNOWN_CLAIMS as u64 {
            t.lease_ends
                .insert(format!("ended-{i}"), (T0, Some(end + S + i)));
        }
        // The new records' horizons come after every ended one's.
        let far = Some(end + 2 * MAX_KNOWN_CLAIMS as u64 * S);
        for n in 0..LEASE_ROOM_BATCH {
            t.record_lease(&format!("new-{n}"), end, far);
            assert_eq!(t.lease_ends.len(), MAX_KNOWN_CLAIMS);
            assert_eq!(
                t.lease_room.len(),
                LEASE_ROOM_BATCH - 1 - n,
                "one pass per batch"
            );
            assert!(!t.lease_ends.contains_key(&format!("ended-{n}")));
            assert!(t.lease_ends.contains_key(&format!("ended-{}", n + 1)));
        }
        t.record_lease(&"new-next".to_string(), end, far);
        assert_eq!(t.lease_room.len(), LEASE_ROOM_BATCH - 1, "the next pass");
        assert!(!t
            .lease_ends
            .contains_key(&format!("ended-{LEASE_ROOM_BATCH}")));
        assert!(t
            .lease_ends
            .contains_key(&format!("ended-{}", LEASE_ROOM_BATCH + 1)));
        assert!(t.lease_ends.contains_key("new-0") && t.lease_ends.contains_key("new-next"));
    }

    /// A claim no longer held whose horizon comes before the last pass's candidates is the next
    /// forgotten, not a candidate; a candidate held again is passed over (its lease stays
    /// recorded).
    #[test]
    fn the_lease_record_forgotten_at_the_bound_is_always_the_first_not_held() {
        let mut t = table(1, 64);
        let end = T0 + 3600 * S;
        let mut early = peer_claim(2, "203.0.113.131", T0);
        early.expires_ms = Some(end + 2 * S);
        let mut again = peer_claim(2, "203.0.113.132", T0);
        again.expires_ms = Some(end + 3 * S);
        assert_eq!(t.adopt(early.clone(), true, T0), Adoption::Enforced);
        assert_eq!(t.adopt(again.clone(), true, T0), Adoption::Enforced);
        // "again" is let go before the pass, so it is a candidate; "early" is held through it.
        assert!(t.forget_held(&again.id()).is_some());
        t.lease_ends
            .insert("ended-0".to_string(), (T0, Some(end + S)));
        for i in 1..MAX_KNOWN_CLAIMS as u64 - 2 {
            t.lease_ends
                .insert(format!("ended-{i}"), (T0, Some(end + 10 * S + i)));
        }
        let far = Some(end + 2 * MAX_KNOWN_CLAIMS as u64 * S);
        t.record_lease(&"new-0".to_string(), end, far);
        assert!(!t.lease_ends.contains_key("ended-0"));
        assert_eq!(
            t.lease_room.last().map(|(_, id)| id.clone()),
            Some(again.id())
        );
        // Held again (its target is still blocked here, so it is held, not enforced anew):
        // passed over, its record kept.
        assert!(matches!(
            t.adopt(again.clone(), true, T0 + S),
            Adoption::Held(_) | Adoption::Enforced
        ));
        assert!(t.claims.contains_key(&again.id()));
        t.record_lease(&"new-1".to_string(), end, far);
        assert!(
            t.lease_ends.contains_key(&again.id()),
            "held again, passed over"
        );
        assert!(!t.lease_ends.contains_key("ended-1"));
        assert!(t.lease_ends.contains_key("ended-2"));
        // Let go with a horizon before the candidates': forgotten next.
        assert!(t.forget_held(&early.id()).is_some());
        t.record_lease(&"new-2".to_string(), end, far);
        assert!(
            !t.lease_ends.contains_key(&early.id()),
            "the first not held"
        );
        assert!(t.lease_ends.contains_key("ended-2"));
        t.record_lease(&"new-3".to_string(), end, far);
        assert!(!t.lease_ends.contains_key("ended-2"));
        assert!(t.lease_ends.contains_key("ended-3"));
    }

    fn peer_claim(issuer: u64, target: &str, issued: u64) -> Claim {
        Claim {
            issuer,
            kind: ClaimKind::Detector,
            target: target.into(),
            issued_ms: issued,
            expires_ms: None,
            reason: "peer".into(),
        }
    }

    fn one_slot(t: &mut BlockTable<FakeLists>, issuer: u64, now: u64) {
        let mut per_peer = HashMap::new();
        per_peer.insert(
            issuer,
            Envelope {
                max_active: 1,
                max_known: PEER_MAX_KNOWN_DEFAULT,
                ..Envelope::unlimited(POLICY.max)
            },
        );
        t.configure_peers(Envelope::unlimited(POLICY.max), per_peer, Quorum::OFF, now);
    }

    /// ADR-0007: a compromised node must not have unlimited power over others. A peer confined
    /// to one enforcement slot floods 262 144 non-expiring claims; a month later this node's own
    /// detection and a third node's claim are still admitted (ADR-0025).
    #[test]
    fn a_one_slot_peer_cannot_deny_this_nodes_own_detections_by_volume() {
        let mut n1 = table(1, 64);
        one_slot(&mut n1, 2, T0);
        for i in 0..MAX_KNOWN_CLAIMS as u32 {
            let target = std::net::Ipv4Addr::from(0x0a00_0000u32 + i).to_string();
            n1.adopt(peer_claim(2, &target, T0), true, T0);
        }
        assert!(n1.active() <= 1, "the envelope holds");
        assert_eq!(
            n1.known_of(2),
            PEER_MAX_KNOWN_DEFAULT,
            "the peer stops at its share"
        );
        let later = T0 + 30 * 24 * 3600 * S;
        n1.tick(later);
        let mut n3 = table(3, 64);
        let other = detect(&mut n3, "198.51.100.7", later);
        assert!(!matches!(
            n1.adopt(other, true, later),
            Adoption::Refused(_)
        ));
        assert!(n1
            .add_local(ip("198.51.100.8"), ClaimKind::Detector, "own", later)
            .is_ok());
    }

    #[test]
    fn an_explicit_large_peer_share_can_exhaust_the_shared_peer_budget() {
        let mut t = table(1, 64);
        let budget = MAX_KNOWN_CLAIMS - OWN_RESERVE;
        let envelope = Envelope {
            max_known: budget,
            max_active: 1,
            ..Envelope::unlimited(POLICY.max)
        };
        assert!(t.configure_peers(envelope, HashMap::new(), Quorum::OFF, T0));
        for i in 0..budget as u32 {
            let target = std::net::Ipv4Addr::from(0x0a00_0000u32 + i).to_string();
            assert!(!matches!(
                t.adopt(peer_claim(2, &target, T0), true, T0),
                Adoption::Refused(_)
            ));
        }
        assert_eq!(t.known_of(2), budget);
        assert_eq!(
            t.adopt(peer_claim(3, "198.51.100.7", T0), true, T0),
            Adoption::Refused(TOO_MANY_CLAIMS)
        );
        assert!(t
            .add_local(ip("198.51.100.8"), ClaimKind::Detector, "own", T0)
            .is_ok());
    }

    #[test]
    fn a_reload_below_held_known_claims_keeps_the_previous_envelopes() {
        let mut t = table(1, 64);
        for i in 0..3 {
            assert!(!matches!(
                t.adopt(
                    peer_claim(2, &format!("203.0.113.{}", 10 + i), T0),
                    true,
                    T0
                ),
                Adoption::Refused(_)
            ));
        }
        let before = t.envelope(2).max_known;
        let one = Envelope {
            max_known: 1,
            ..Envelope::unlimited(POLICY.max)
        };
        assert!(
            !t.configure_peers(one, HashMap::new(), Quorum::OFF, T0 + S),
            "reload accepted a share below its three held claims"
        );
        assert_eq!(t.envelope(2).max_known, before);
        assert_eq!(t.known_of(2), 3);
        assert!(t.is_blocked(ip("203.0.113.10")), "no claim is discarded");
        // The same check applies to an explicit per-peer override, not just the default.
        assert!(!t.configure_peers(
            Envelope::unlimited(POLICY.max),
            HashMap::from([(2, one)]),
            Quorum::OFF,
            T0 + S
        ));
        assert_eq!(t.envelope(2).max_known, before);
    }

    #[test]
    fn a_reload_at_the_held_known_claims_bound_applies_and_ignores_own_claims() {
        let mut t = table(1, 64);
        for i in 0..3 {
            detect(&mut t, &format!("198.51.100.{}", 10 + i), T0);
        }
        assert!(!matches!(
            t.adopt(peer_claim(2, "203.0.113.10", T0), true, T0),
            Adoption::Refused(_)
        ));
        let one = Envelope {
            max_known: 1,
            ..Envelope::unlimited(POLICY.max)
        };
        assert!(t.configure_peers(one, HashMap::new(), Quorum::OFF, T0 + S));
        assert_eq!(t.envelope(2).max_known, 1);
        assert_eq!(t.known_of(1), 3, "own reserve is not a peer share");
        assert_eq!(
            t.adopt(peer_claim(2, "203.0.113.11", T0), true, T0 + S),
            Adoption::Refused(PEER_SHARE_FULL)
        );
        assert!(!matches!(
            t.adopt(peer_claim(3, "203.0.113.12", T0), true, T0 + S),
            Adoption::Refused(_)
        ));
        let zero = Envelope {
            max_known: 0,
            ..one
        };
        assert!(t.configure_peers(one, HashMap::from([(4, zero)]), Quorum::OFF, T0 + S));
        assert_eq!(
            t.adopt(peer_claim(4, "203.0.113.13", T0), true, T0 + S),
            Adoption::Refused(PEER_SHARE_FULL)
        );
    }

    /// A peer at its known-claims share is refused with its own reason, and the refused claim
    /// is not held; another peer's claim still fits (ADR-0025).
    #[test]
    fn a_peer_beyond_its_known_claims_share_is_refused_alone() {
        let three = Envelope {
            max_known: 3,
            ..Envelope::unlimited(POLICY.max)
        };
        let mut t = limited(1, Envelope::unlimited(POLICY.max), &[(2, three)]);
        for i in 0..3 {
            let target = format!("203.0.113.{}", 10 + i);
            assert!(!matches!(
                t.adopt(peer_claim(2, &target, T0), true, T0),
                Adoption::Refused(_)
            ));
        }
        assert_eq!(
            t.adopt(peer_claim(2, "203.0.113.20", T0), true, T0),
            Adoption::Refused(PEER_SHARE_FULL)
        );
        assert_eq!(t.known_of(2), 3);
        assert!(!matches!(
            t.adopt(peer_claim(3, "203.0.113.21", T0), true, T0),
            Adoption::Refused(_)
        ));
    }

    /// ADR-0025 amendment 2026-10-29: a claim its issuer superseded is forgotten once the
    /// retraction arrives, so a peer escalating on a target does not fill its share here with
    /// claims that can never count again (3 843 of 4 611 claims after 45 min of the 256-address
    /// soak were such claims). Its lease record stays to its own horizon (ADR-0003).
    #[test]
    fn a_claim_its_issuer_took_back_holds_no_share_here() {
        let two = Envelope {
            max_known: 2,
            ..Envelope::unlimited(POLICY.max)
        };
        let mut t = limited(1, Envelope::unlimited(POLICY.max), &[(2, two)]);
        let mut peer = table(2, 64);
        let first = detect(&mut peer, "203.0.113.30", T0);
        // A repeat that doubles the block supersedes the first claim (R26-05).
        let second = detect(&mut peer, "203.0.113.30", T0 + 10 * S);
        assert_ne!(first.id(), second.id());
        assert_eq!(t.adopt(first.clone(), true, T0), Adoption::Enforced);
        assert_eq!(
            t.adopt(second, true, T0 + 10 * S),
            Adoption::Held("already blocked")
        );
        t.take_persisted(T0 + 10 * S);
        let (_, retracted) = peer.snapshot(T0 + 10 * S);
        assert!(retracted.contains(&first.id()));
        t.retract(2, &retracted, T0 + 11 * S);
        assert!(
            !t.claims.contains_key(&first.id()),
            "the superseded claim is still held"
        );
        assert_eq!(t.known_of(2), 1);
        assert!(
            t.take_persisted(T0 + 11 * S)
                .peer_ends
                .iter()
                .any(|(id, _, _)| *id == first.id()),
            "its lease record left the state"
        );
        assert!(t.is_blocked(ip("203.0.113.30")));
        assert_eq!(
            t.adopt(peer_claim(2, "203.0.113.31", T0), true, T0 + 11 * S),
            Adoption::Enforced,
            "the peer's share is still taken by a claim it took back"
        );
        // A late copy of the superseded claim is answered by the record and not held again.
        assert_eq!(
            t.adopt(first.clone(), true, T0 + 12 * S),
            Adoption::Held("retracted")
        );
        assert!(!t.claims.contains_key(&first.id()));
        assert_eq!(t.known_of(2), 2);
    }

    /// The same on the issuing node: a superseded or lifted own claim is not held, so it leaves
    /// the state file and the known-claims room; its retraction record stays and is saved.
    #[test]
    fn a_superseded_or_lifted_own_claim_leaves_the_table_and_the_state_file() {
        let mut t = table(1, 64);
        let first = detect(&mut t, "203.0.113.32", T0);
        let second = detect(&mut t, "203.0.113.32", T0 + 10 * S);
        assert!(
            !t.claims.contains_key(&first.id()),
            "the superseded claim is still held"
        );
        assert_eq!(t.known_of(1), 1);
        let saved = t.take_persisted(T0 + 10 * S);
        assert_eq!(saved.claims, vec![second.clone()]);
        assert!(saved.retracted.iter().any(|(id, _)| *id == first.id()));
        t.lift(ip("203.0.113.32"), T0 + 11 * S).unwrap();
        assert!(
            !t.claims.contains_key(&second.id()),
            "the lifted claim is still held"
        );
        assert!(t.take_persisted(T0 + 11 * S).claims.is_empty());
        assert!(!t.is_blocked(ip("203.0.113.32")));
    }

    /// A state file written before that may list a retracted own claim; restoring it holds the
    /// record, not the claim.
    #[test]
    fn a_retracted_own_claim_in_an_older_state_file_is_not_held_again() {
        let mut t = table(1, 64);
        let first = detect(&mut t, "203.0.113.33", T0);
        let second = detect(&mut t, "203.0.113.33", T0 + 10 * S);
        let mut saved = t.take_persisted(T0 + 10 * S);
        saved.claims.push(first.clone());
        let mut again = table(1, 64);
        assert_eq!(again.restore(saved, |_| true, T0 + 11 * S), (1, 0));
        assert!(!again.claims.contains_key(&first.id()));
        assert!(again.claims.contains_key(&second.id()));
        assert!(again.is_blocked(ip("203.0.113.33")));
    }

    /// A peer's share frees exactly as its claims go: one expired claim of two makes room for
    /// one more, not for two (ADR-0025).
    #[test]
    fn a_peers_share_frees_exactly_as_its_claims_end() {
        let two = Envelope {
            max_known: 2,
            ..Envelope::unlimited(POLICY.max)
        };
        let mut t = limited(1, Envelope::unlimited(POLICY.max), &[(2, two)]);
        let ending = |target: &str, secs: u64| Claim {
            expires_ms: Some(T0 + secs * S),
            ..peer_claim(2, target, T0)
        };
        assert!(!matches!(
            t.adopt(ending("203.0.113.30", 60), true, T0),
            Adoption::Refused(_)
        ));
        assert!(!matches!(
            t.adopt(ending("203.0.113.31", 600), true, T0),
            Adoption::Refused(_)
        ));
        let later = T0 + 61 * S;
        t.tick(later);
        assert_eq!(
            t.known_of(2),
            1,
            "the ended claim still counts against the share"
        );
        assert!(!matches!(
            t.adopt(ending("203.0.113.32", 600), true, later),
            Adoption::Refused(_)
        ));
        assert_eq!(t.known_of(2), 2);
        assert_eq!(
            t.adopt(ending("203.0.113.33", 600), true, later),
            Adoption::Refused(PEER_SHARE_FULL),
            "the share freed more room than the claims that ended"
        );
    }

    /// Peers with no share limit together stop at the room kept for this node's own decisions:
    /// the table is never so full of peer claims that an own detection is refused (ADR-0025).
    #[test]
    fn peers_together_leave_the_room_kept_for_this_nodes_own_decisions() {
        let mut t = table(1, 64);
        let mut refused = 0;
        for i in 0..MAX_KNOWN_CLAIMS as u32 {
            let issuer = 2 + u64::from(i % 4);
            let target = std::net::Ipv4Addr::from(0x0a00_0000u32 + i).to_string();
            if matches!(
                t.adopt(peer_claim(issuer, &target, T0), true, T0),
                Adoption::Refused(_)
            ) {
                refused += 1;
            }
        }
        assert_eq!(t.claims.len(), MAX_KNOWN_CLAIMS - OWN_RESERVE);
        assert_eq!(refused, OWN_RESERVE);
        for i in 0..8u8 {
            let own = ip(&format!("198.51.100.{}", i + 1));
            assert!(t.add_local(own, ClaimKind::Detector, "own", T0).is_ok());
        }
    }

    #[test]
    fn a_claim_that_waits_for_a_slot_keeps_its_earlier_lease_end() {
        // R26-07 through the quota queue: a claim leased before a restart that has to wait for
        // a slot afterwards is enforced only until its original lease end.
        let (a, b) = (
            peer_claim(2, "203.0.113.70", T0),
            peer_claim(2, "203.0.113.71", T0),
        );
        let mut n1 = table(1, 64);
        one_slot(&mut n1, 2, T0);
        assert_eq!(n1.adopt(b.clone(), true, T0), Adoption::Enforced);
        let restart = T0 + 400 * S; // b's lease (max 600 s) ends at T0 + 600 s
        let mut restarted = table(1, 64);
        one_slot(&mut restarted, 2, restart);
        restarted.restore(n1.take_persisted(restart), |_| true, restart);
        let a_id = a.id();
        assert_eq!(restarted.adopt(a, true, restart), Adoption::Enforced);
        assert_eq!(restarted.adopt(b, true, restart), Adoption::Held("quota"));
        // a's slot frees at restart + 600 s... too late for b; free it sooner with a retraction.
        restarted.retract(2, &[a_id], restart + 100 * S);
        restarted.tick(restart + 100 * S);
        assert!(
            restarted.is_blocked(ip("203.0.113.71")),
            "b takes the freed slot"
        );
        restarted.tick(T0 + 600 * S);
        assert!(
            !restarted.is_blocked(ip("203.0.113.71")),
            "b is enforced past its original lease end"
        );
    }

    /// Claims over a peer's envelope are counted while they wait, and not once they are enforced.
    #[test]
    fn claims_waiting_for_a_slot_are_counted() {
        let (a, b) = (
            peer_claim(2, "203.0.113.80", T0),
            peer_claim(2, "203.0.113.81", T0),
        );
        let mut n1 = table(1, 64);
        one_slot(&mut n1, 2, T0);
        let a_id = a.id();
        assert_eq!(n1.adopt(a, true, T0), Adoption::Enforced);
        assert_eq!(n1.waiting_claims(T0 + S), 0);
        assert_eq!(n1.adopt(b, true, T0), Adoption::Held("quota"));
        assert_eq!(
            n1.waiting_claims(T0 + S),
            1,
            "b waits for the peer's only slot"
        );
        n1.retract(2, &[a_id], T0 + S);
        n1.tick(T0 + S);
        assert!(n1.is_blocked(ip("203.0.113.81")), "b takes the freed slot");
        assert_eq!(n1.waiting_claims(T0 + S), 0, "b no longer waits");
        // A waiting claim its issuer retracts stays in the queue until it is reached, but no
        // longer waits.
        let c = peer_claim(2, "203.0.113.82", T0 + S);
        let c_id = c.id();
        assert_eq!(n1.adopt(c, true, T0 + S), Adoption::Held("quota"));
        assert_eq!(n1.waiting_claims(T0 + S), 1);
        n1.retract(2, &[c_id], T0 + 2 * S);
        assert_eq!(
            n1.waiting_claims(T0 + 2 * S),
            0,
            "a retracted claim does not wait"
        );
    }

    #[test]
    fn lifted_claims_resent_by_their_issuer_take_no_slots() {
        // Found by the machine: after a restart, a peer resending claims the operator had lifted
        // used up its quota with them, so its new claims waited.
        let mut n1 = table(1, 64);
        one_slot(&mut n1, 2, T0);
        let old = peer_claim(2, "203.0.113.73", T0);
        assert_eq!(n1.adopt(old.clone(), true, T0), Adoption::Enforced);
        n1.lift(ip("203.0.113.73"), T0).unwrap();
        let mut restarted = table(1, 64);
        one_slot(&mut restarted, 2, T0 + S);
        restarted.restore(n1.take_persisted(T0 + S), |_| true, T0 + S);
        assert_eq!(
            restarted.adopt(old, true, T0 + S),
            Adoption::Held("retracted")
        );
        assert_eq!(
            restarted.adopt(peer_claim(2, "203.0.113.74", T0 + S), true, T0 + S),
            Adoption::Enforced,
            "the lifted claim holds the peer's only slot"
        );
    }

    #[test]
    fn a_target_that_becomes_protected_is_released_and_its_waiting_claims_stay_out() {
        // Found by the machine: a peer's claim waiting for a slot whose target became protected
        // was still promoted to a slot.
        let mut t = table(1, 64);
        one_slot(&mut t, 2, T0);
        let (a, b) = (
            peer_claim(2, "203.0.113.80", T0),
            peer_claim(2, "203.0.113.81", T0),
        );
        let a_id = a.id();
        assert_eq!(t.adopt(a, true, T0), Adoption::Enforced);
        assert_eq!(t.adopt(b, true, T0), Adoption::Held("quota"));
        let protected = ip("203.0.113.81");
        assert!(t.recheck(|net| net != protected, T0).is_empty());
        t.retract(2, &[a_id], T0 + S); // frees the only slot
        t.tick(T0 + S);
        assert!(
            !t.is_blocked(protected),
            "a protected target was promoted to a slot"
        );
        assert_eq!(t.active_by_issuer.get(&2).copied().unwrap_or(0), 0);
        // Protected while blocked: released at once; unprotected again: enforced again.
        let c = peer_claim(3, "203.0.113.82", T0);
        assert_eq!(t.adopt(c, true, T0 + S), Adoption::Enforced);
        let now_protected = ip("203.0.113.82");
        assert_eq!(
            t.recheck(|net| net != now_protected, T0 + S),
            vec![now_protected]
        );
        assert!(!t.is_blocked(now_protected));
        t.recheck(|_| true, T0 + 2 * S);
        t.tick(T0 + 2 * S);
        assert!(
            t.is_blocked(now_protected),
            "no longer protected: the claim counts again"
        );
    }

    #[test]
    fn an_ended_lease_stays_ended_when_the_clock_steps_back() {
        let mut t = table(1, 64);
        let c = peer_claim(2, "203.0.113.72", T0);
        assert_eq!(t.adopt(c, true, T0), Adoption::Enforced);
        let end = T0 + ms(POLICY.max);
        t.tick(end);
        assert!(!t.is_blocked(ip("203.0.113.72")));
        // The clock steps back a minute and something re-examines every target: the ended lease
        // gave up its slot, so it does not count again.
        t.set_pinned([2].into_iter().collect(), end - 60 * S);
        assert!(
            !t.is_blocked(ip("203.0.113.72")),
            "an ended lease came back after a clock step"
        );
    }

    #[test]
    fn claim_identity_is_its_bytes() {
        let mut t = table(1, 8);
        let a = detect(&mut t, "203.0.113.60", T0);
        let b = detect(&mut t, "203.0.113.60", T0 + 1);
        assert_ne!(a.id(), b.id(), "a later decision is a different claim");
        assert_eq!(a.id(), a.clone().id());
        assert_eq!(a.id().len(), 64);
    }

    #[test]
    fn counts_by_family_and_reports_watermark_crossings_once() {
        let mut t = table(1, 64);
        detect(&mut t, "203.0.113.1", T0);
        t.add_local(ip("203.0.113.2"), ClaimKind::Operator, "x", T0)
            .unwrap();
        detect(&mut t, "2001:db8::1", T0);
        assert_eq!(t.active_by_family(), (2, 1));

        let mut mark = Watermark::default();
        assert!(mark.update((7, 0), 10).is_empty());
        assert_eq!(mark.update((8, 0), 10).len(), 1, "crossing up is reported");
        assert!(
            mark.update((9, 0), 10).is_empty(),
            "staying above is not repeated"
        );
        assert_eq!(
            mark.update((7, 9), 10).len(),
            2,
            "v4 back below, v6 crossing up"
        );
    }

    #[test]
    fn targets_parse_canonically_and_print_like_before() {
        assert_eq!(show(&ip("203.0.113.5")), "203.0.113.5");
        assert_eq!(show(&ip("::ffff:203.0.113.5")), "203.0.113.5");
        assert_eq!(
            show(&ip("198.51.100.77/24")),
            "198.51.100.0/24",
            "host bits cleared"
        );
        assert_eq!(
            show(&ip("::ffff:198.51.100.0/120")),
            "198.51.100.0/24",
            "mapped prefix becomes IPv4"
        );
        assert_eq!(show(&ip("2001:db8::1/48")), "2001:db8::/48");
        assert!(parse_target("10.0.0.0/33").is_none());
        assert!(parse_target("example.com").is_none());
        assert_eq!(family_tag(&ip("2001:db8::/48")), "V6");
    }

    #[test]
    fn prefixes_and_hosts_are_separate_targets() {
        let mut t = table(1, 64);
        detect(&mut t, "198.51.100.0/24", T0);
        t.add_local(ip("198.51.100.9"), ClaimKind::Operator, "x", T0)
            .unwrap();
        assert_eq!(t.active_by_family(), (2, 0));
        assert_eq!(t.tick(T0 + 60 * S), vec![ip("198.51.100.0/24")]);
        assert!(t.is_blocked(ip("198.51.100.9")));
    }

    /// Model-based fuzzing: random sequences of everything that can happen to the table —
    /// local decisions, peers' claims (with odd times, wide prefixes, quota and quorum),
    /// retractions, lifts, flushes, failing map deletes, re-pinning, clock steps in both
    /// directions — checked against invariants after every step.
    mod machine {
        use super::*;
        use proptest::prelude::*;

        const TARGETS: &[&str] = &[
            "203.0.113.1",
            "203.0.113.2",
            "203.0.113.0/24",
            "198.51.0.0/16",
            "2001:db8::1",
            "2001:db8::/48",
            "::ffff:203.0.113.1",
        ];
        const PEERS: &[u64] = &[2, 3, 4];

        #[derive(Clone, Debug)]
        enum Op {
            Local {
                t: usize,
                kind: u8,
            },
            Peer {
                issuer: usize,
                t: usize,
                ttl: Option<u64>,
                back: u64,
                allowed: bool,
                reason: u16,
            },
            Retract {
                issuer: usize,
                pick: usize,
            },
            Lift {
                t: usize,
            },
            FlushAll,
            FlushDetector,
            Tick {
                dt: i64,
            },
            FailDelete(bool),
            Pin {
                mask: u8,
            },
            Restart,
            /// The host's protected set changes (addresses or gateways moved).
            Protect {
                mask: u8,
            },
        }

        fn op() -> impl Strategy<Value = Op> {
            let t = 0..TARGETS.len();
            prop_oneof![
                3 => (t.clone(), 0u8..3).prop_map(|(t, kind)| Op::Local { t, kind }),
                4 => (
                    0..PEERS.len(),
                    t.clone(),
                    prop_oneof![Just(None), (0u64..2_000_000).prop_map(Some), Just(Some(u64::MAX))],
                    prop_oneof![Just(0u64), 0u64..5_000_000, Just(u64::MAX)],
                    prop::bool::weighted(0.9),
                    prop_oneof![Just(0u16), Just(600u16)],
                )
                    .prop_map(|(issuer, t, ttl, back, allowed, reason)| Op::Peer {
                        issuer, t, ttl, back, allowed, reason
                    }),
                2 => (0..PEERS.len() + 1, any::<usize>()).prop_map(|(issuer, pick)| Op::Retract { issuer, pick }),
                2 => t.prop_map(|t| Op::Lift { t }),
                1 => Just(Op::FlushAll),
                1 => Just(Op::FlushDetector),
                4 => prop_oneof![
                    4 => 0i64..700_000,
                    1 => -120_000i64..0,
                    1 => Just(24 * 3600 * 1000i64),
                ]
                .prop_map(|dt| Op::Tick { dt }),
                1 => any::<bool>().prop_map(Op::FailDelete),
                1 => any::<u8>().prop_map(|mask| Op::Pin { mask }),
                1 => Just(Op::Restart),
                1 => any::<u8>().prop_map(|mask| Op::Protect { mask }),
            ]
        }

        fn configure(t: &mut BlockTable<FakeLists>, now: u64) {
            let mut per_peer = HashMap::new();
            per_peer.insert(
                3,
                Envelope {
                    max_active: 2,
                    max_known: PEER_MAX_KNOWN_DEFAULT,
                    max_ttl: Duration::from_secs(300),
                    min_prefix_v4: 24,
                    min_prefix_v6: 48,
                },
            );
            t.configure_peers(
                Envelope::unlimited(POLICY.max),
                per_peer,
                Quorum {
                    k: 2,
                    wide_v4: 24,
                    wide_v6: 64,
                },
                now,
            );
        }

        /// Invariants that hold after every step.
        fn check(t: &BlockTable<FakeLists>, now: u64, settled: bool) -> Result<(), TestCaseError> {
            prop_assert_eq!(
                t.support_reasons,
                t.support.values().map(Vec::len).sum::<usize>(),
                "the reason count is the reasons held"
            );
            prop_assert!(t.support_reasons <= MAX_SUPPORT_REASONS);
            prop_assert_eq!(
                t.refused_count,
                t.refused_len(),
                "the refused count is the ids held"
            );
            prop_assert!(t.refused_count <= MAX_REFUSED_CLAIMS);
            prop_assert_eq!(
                t.own_records,
                t.retractions.values().filter(|r| r.own(t.node_id)).count(),
                "the count of own records is the own records held"
            );
            prop_assert_eq!(t.refused_below_reserve, 0);
            prop_assert_eq!(
                &t.lists.nets,
                &t.applied,
                "applied is exactly what the kernel map holds"
            );
            prop_assert!(
                t.pending.iter().all(|n| t.queued.contains(n)),
                "every pending target is queued for retry"
            );
            prop_assert!(
                t.applied_cause.len() == t.applied.len()
                    && t.applied.iter().all(|n| t.applied_cause.contains_key(n)),
                "the cause is known exactly for applied targets"
            );
            prop_assert!(
                t.applied_at.len() == t.applied.len()
                    && t.applied.iter().all(|n| t.applied_at.contains_key(n)),
                "the applied time is known exactly for applied targets"
            );
            prop_assert!(
                t.pending.len() == t.pending_since.len()
                    && t.pending.iter().all(|n| t.pending_since.contains_key(n)),
                "pending ages follow the pending set"
            );
            for (issuer, n) in &t.active_by_issuer {
                let held = t
                    .claims
                    .values()
                    .filter(|h| h.claim.issuer == *issuer && h.in_quota)
                    .count();
                prop_assert_eq!(*n, held, "slot count of node {}", issuer);
                prop_assert!(
                    *n <= t.envelope(*issuer).max_active,
                    "node {} over its envelope",
                    issuer
                );
            }
            for (id, h) in &t.claims {
                if h.in_quota && h.claim.issuer != 1 {
                    prop_assert!(
                        h.allowed && !t.retracted(id, h),
                        "a claim that cannot count holds one of {}'s slots",
                        h.claim.issuer
                    );
                }
            }
            for (net, ids) in &t.by_target {
                prop_assert!(!ids.is_empty(), "empty target set kept for {}", net);
                for id in ids {
                    let h = t.claims.get(id);
                    prop_assert!(
                        h.is_some_and(|h| h.net == *net),
                        "by_target points to a missing or other claim"
                    );
                }
            }
            prop_assert_eq!(
                t.claims.len(),
                t.by_target.values().map(|s| s.len()).sum::<usize>(),
                "every claim is indexed by its target"
            );
            // ADR-7: a prefix wider than /24 (/64) that only peers claim is enforced only with
            // claims from two distinct nodes that count here.
            for net in t.applied.iter().filter(|n| !t.pending.contains(n)) {
                let wide = match net {
                    IpNet::V4(n) => n.prefix_len() < 24,
                    IpNet::V6(n) => n.prefix_len() < 64,
                };
                let ids = t.by_target.get(net).into_iter().flatten();
                let counting: Vec<&Held> = ids
                    .filter_map(|id| t.claims.get(id).filter(|h| t.counts(id, h, now)))
                    .collect();
                if wide && !counting.iter().any(|h| h.claim.issuer == 1) {
                    let issuers: HashSet<u64> = counting.iter().map(|h| h.claim.issuer).collect();
                    prop_assert!(
                        issuers.len() >= 2,
                        "{} enforced for peers {:?} without quorum",
                        net,
                        issuers
                    );
                }
            }
            if settled {
                let mut nets: HashSet<IpNet> = t.by_target.keys().copied().collect();
                nets.extend(t.applied.iter().copied());
                for net in nets {
                    prop_assert_eq!(
                        t.applied.contains(&net),
                        t.wanted(&net, now),
                        "{} not converged at {}",
                        net,
                        now
                    );
                }
            }
            Ok(())
        }

        fn dump(label: &str, t: &BlockTable<FakeLists>, now: u64) {
            let rel = |x: u64| x as i128 - now as i128;
            eprintln!("--- {} applied {:?}", label, t.applied);
            for (id, h) in &t.claims {
                eprintln!(
                    "  {} {} exp={:?} until={:?} allowed={} quota={} ended={} retr={:?} lease={:?}",
                    h.claim.issuer,
                    h.net,
                    h.claim.expires_ms.map(rel),
                    h.until_ms.map(rel),
                    h.allowed,
                    h.in_quota,
                    h.ended,
                    t.retractions.get(id).map(|r| (
                        r.operator,
                        r.by_nodes.clone(),
                        r.forget_ms.map(rel)
                    )),
                    t.lease_ends.get(id).map(|(e, _)| rel(*e)),
                );
            }
        }

        fn run(ops: Vec<Op>) -> Result<(), TestCaseError> {
            let mut now = T0;
            let mut t = table(1, 1024);
            configure(&mut t, now);
            let mut known: Vec<Claim> = Vec::new();
            // Ghost state: claims the operator lifted, kept outside the table.
            let mut lifted: HashSet<ClaimId> = HashSet::new();
            // Targets the host protects now (Op::Protect); enforcement must never cover them.
            let mut protected: HashSet<IpNet> = HashSet::new();
            let lift_where = |t: &BlockTable<FakeLists>,
                              lifted: &mut HashSet<ClaimId>,
                              f: &dyn Fn(&Held) -> bool| {
                for (id, h) in &t.claims {
                    if h.claim.kind != ClaimKind::Static && f(h) {
                        lifted.insert(id.clone());
                    }
                }
            };
            for op in ops {
                match op {
                    Op::Local { t: i, kind } => {
                        let kind = [ClaimKind::Detector, ClaimKind::Operator, ClaimKind::Static]
                            [kind as usize];
                        // The node refuses protected targets before any claim exists.
                        if protected.contains(&canonical(ip(TARGETS[i]))) {
                            continue;
                        }
                        if let Ok(a) = t.add_local(ip(TARGETS[i]), kind, "fuzz", now) {
                            // A lifted operator ban is deleted, so the same bytes again (same
                            // millisecond) are a new ban.
                            if kind == ClaimKind::Operator {
                                lifted.remove(&a.claim.id());
                            }
                            known.push(a.claim);
                        }
                    }
                    Op::Peer {
                        issuer,
                        t: i,
                        ttl,
                        back,
                        allowed,
                        reason,
                    } => {
                        let issued = now.saturating_sub(back);
                        let claim = Claim {
                            issuer: PEERS[issuer],
                            kind: ClaimKind::Detector,
                            target: show(&canonical(ip(TARGETS[i]))),
                            issued_ms: issued,
                            expires_ms: ttl.map(|d| issued.saturating_add(d)),
                            reason: "r".repeat(reason as usize),
                        };
                        known.push(claim.clone());
                        // As in the node: the verdict depends on the target only.
                        let _ = allowed;
                        let allowed = !protected.contains(&canonical(ip(TARGETS[i])));
                        t.adopt(claim, allowed, now);
                    }
                    Op::Retract { issuer, pick } => {
                        if !known.is_empty() {
                            let c = &known[pick % known.len()];
                            let by = if issuer == PEERS.len() {
                                1
                            } else {
                                PEERS[issuer]
                            };
                            t.retract(by, &[c.id()], now);
                        }
                    }
                    Op::Lift { t: i } => {
                        // Every decision about the target known at the time, enforced or not
                        // (a claim waiting for a slot is lifted too); later ones are new.
                        let net = canonical(ip(TARGETS[i]));
                        let before = t.claims.keys().cloned().collect::<HashSet<_>>();
                        if t.lift(net, now).is_ok() {
                            lift_where(&t, &mut lifted, &|h| {
                                h.net == net && before.contains(&h.claim.id())
                            });
                        }
                    }
                    Op::FlushAll => {
                        lift_where(&t, &mut lifted, &|_| true);
                        t.flush_all(now);
                    }
                    Op::FlushDetector => {
                        lift_where(&t, &mut lifted, &|h| h.claim.kind == ClaimKind::Detector);
                        t.flush_detector(now);
                    }
                    Op::Tick { dt } => {
                        now = now.saturating_add_signed(dt);
                        t.tick(now);
                    }
                    Op::FailDelete(on) => t.lists.fail_delete = on,
                    Op::Protect { mask } => {
                        protected = TARGETS
                            .iter()
                            .enumerate()
                            .filter(|(i, _)| mask & (1 << i) != 0)
                            .map(|(_, t)| canonical(ip(t)))
                            .collect();
                        let p = protected.clone();
                        t.recheck(|net| !p.contains(&net), now);
                    }
                    Op::Pin { mask } => {
                        let pinned = PEERS
                            .iter()
                            .enumerate()
                            .filter(|(i, _)| mask & (1 << i) != 0)
                            .map(|(_, p)| *p)
                            .collect();
                        t.set_pinned(pinned, now);
                    }
                    Op::Restart => {
                        // What a restart keeps: this node's own decisions and lifts.
                        let state = t.take_persisted(now);
                        let bytes = serde_json::to_vec(&state).unwrap();
                        let own_before: HashSet<IpNet> = t
                            .by_target
                            .iter()
                            .filter(|(_, ids)| {
                                ids.iter().any(|id| {
                                    let h = &t.claims[id];
                                    h.claim.issuer == 1
                                        && h.claim.kind != ClaimKind::Static
                                        && t.effective(id, h, now)
                                })
                            })
                            .map(|(net, _)| *net)
                            .collect();
                        let mut fresh = table(1, 1024);
                        fresh.lists.fail_delete = t.lists.fail_delete;
                        configure(&mut fresh, now);
                        let p = protected.clone();
                        fresh.restore(
                            serde_json::from_slice(&bytes).unwrap(),
                            |net| !p.contains(&net),
                            now,
                        );
                        fresh.tick(now);
                        let own_after: HashSet<IpNet> = fresh.applied.clone();
                        prop_assert_eq!(
                            &own_before,
                            &own_after,
                            "a restart keeps exactly this node's effective decisions"
                        );
                        // Then the peers resync: each sends its live claims and its retractions,
                        // in the order they were first sent. The operator's lifts must hold.
                        fresh.set_pinned(
                            t.pinned
                                .clone()
                                .unwrap_or_else(|| PEERS.iter().copied().collect()),
                            now,
                        );
                        let mut sent = HashSet::new();
                        for c in &known {
                            let id = c.id();
                            if c.issuer == 1 || !sent.insert(id.clone()) {
                                continue;
                            }
                            let Some(h) = t.claims.get(&id) else { continue };
                            let by_issuer = t
                                .retractions
                                .get(&id)
                                .is_some_and(|r| r.by_nodes.contains(&c.issuer));
                            if by_issuer {
                                fresh.retract(c.issuer, std::slice::from_ref(&id), now);
                            } else if h.claim.live_at(now) {
                                let allowed = c.net().is_none_or(|n| !protected.contains(&n));
                                fresh.adopt(c.clone(), allowed, now);
                            }
                        }
                        fresh.tick(now);
                        t.tick(now);
                        if std::env::var("SOKOL_FUZZ_DEBUG").is_ok() {
                            dump("before", &t, now);
                            dump("after", &fresh, now);
                        }
                        // Every claim the operator lifted stays without effect.
                        for (id, r) in &t.retractions {
                            if r.operator {
                                if let Some(h) = fresh.claims.get(id) {
                                    prop_assert!(
                                        !fresh.effective(id, h, now),
                                        "operator lift of {}'s claim on {} undone by a resync after restart",
                                        h.claim.issuer, h.net
                                    );
                                }
                            }
                        }
                        t = fresh;
                    }
                }
                check(&t, now, false)?;
                for net in t.applied.iter().filter(|n| !t.pending.contains(n)) {
                    prop_assert!(
                        !protected.contains(net),
                        "{} is protected but enforced",
                        net
                    );
                }
                for id in &lifted {
                    if let Some(h) = t.claims.get(id) {
                        prop_assert!(
                            !t.effective(id, h, now),
                            "{}'s claim on {} counts again after the operator lifted it",
                            h.claim.issuer,
                            h.net
                        );
                    }
                }
            }
            // With deletes working and time moving on, everything converges.
            t.lists.fail_delete = false;
            t.tick(now);
            check(&t, now, true)?;
            Ok(())
        }

        /// Found by the machine: after a restart a peer's claim whose lease had run out waited
        /// for a quota slot and was then given a fresh lease (R26-07 bypass).
        #[test]
        fn a_claim_whose_lease_ran_out_gets_no_new_one_through_the_queue() {
            use Op::*;
            let ops = vec![
                Peer {
                    issuer: 0,
                    t: 1,
                    ttl: Some(u64::MAX),
                    back: 0,
                    allowed: true,
                    reason: 0,
                },
                Peer {
                    issuer: 1,
                    t: 0,
                    ttl: None,
                    back: 0,
                    allowed: false,
                    reason: 0,
                },
                Peer {
                    issuer: 1,
                    t: 0,
                    ttl: Some(1085013),
                    back: 0,
                    allowed: false,
                    reason: 0,
                },
                Tick { dt: 300000 },
                Lift { t: 1 },
                Peer {
                    issuer: 1,
                    t: 1,
                    ttl: None,
                    back: 0,
                    allowed: true,
                    reason: 0,
                },
                Tick { dt: 300000 },
                Restart,
            ];
            if let Err(e) = run(ops) {
                panic!("{}", e);
            }
        }

        /// Found by the machine: after a clock step back and two restarts, an operator lift was
        /// forgotten before the lifted peer claim's (re-lengthened) lease ended.
        #[test]
        fn a_lift_outlives_the_lease_across_clock_steps_and_restarts() {
            use Op::*;
            let ops = vec![
                Peer {
                    issuer: 2,
                    t: 0,
                    ttl: None,
                    back: 0,
                    allowed: true,
                    reason: 0,
                },
                Tick { dt: -27143 },
                Restart,
                Lift { t: 0 },
                Tick { dt: 498025 },
                Restart,
                Tick { dt: 101975 },
            ];
            if let Err(e) = run(ops) {
                panic!("{}", e);
            }
        }

        /// Found by the machine: FLUSH_ALL left a peer's wide-prefix claim that was waiting
        /// for quorum; a second node's claim then enforced it.
        #[test]
        fn a_flush_lifts_claims_that_wait_for_a_quorum() {
            use Op::*;
            let ops = vec![
                Peer {
                    issuer: 0,
                    t: 5,
                    ttl: None,
                    back: 0,
                    allowed: true,
                    reason: 0,
                },
                FlushAll,
                Peer {
                    issuer: 1,
                    t: 5,
                    ttl: None,
                    back: 0,
                    allowed: true,
                    reason: 0,
                },
            ];
            if let Err(e) = run(ops) {
                panic!("{}", e);
            }
        }

        /// Found by the machine: a lifted claim that never had a lease (it waited for a slot)
        /// was forgotten at its would-be lease end and got a fresh lease when resent.
        #[test]
        fn a_lift_of_a_waiting_claim_outlives_restarts() {
            use Op::*;
            let ops = vec![
                Peer {
                    issuer: 1,
                    t: 0,
                    ttl: None,
                    back: 0,
                    allowed: true,
                    reason: 0,
                },
                Peer {
                    issuer: 1,
                    t: 0,
                    ttl: None,
                    back: 1,
                    allowed: true,
                    reason: 0,
                },
                Peer {
                    issuer: 1,
                    t: 6,
                    ttl: None,
                    back: 2,
                    allowed: true,
                    reason: 0,
                },
                FlushAll,
                Tick { dt: 86_400_000 },
                Restart,
            ];
            if let Err(e) = run(ops) {
                panic!("{}", e);
            }
        }

        proptest! {
            #![proptest_config(ProptestConfig {
                cases: std::env::var("SOKOL_FUZZ_CASES").ok().and_then(|v| v.parse().ok()).unwrap_or(4096),
                max_shrink_iters: 4096,
                ..ProptestConfig::default()
            })]
            #[test]
            fn the_table_keeps_its_invariants(ops in prop::collection::vec(op(), 1..60)) {
                run(ops)?;
            }
        }
    }

    /// Mesh convergence as a fixed point of repair. Whatever happened before (detections and
    /// retractions on any node; claims and retraction lists sent, then arriving later, in any
    /// order, repeated or never; time passing past expiry), one exchange between every pair of nodes
    /// leaves every node's view of every issuer equal to that issuer's own, the same addresses
    /// blocked on every node, and a second exchange changes nothing.
    mod mesh {
        use super::*;
        use proptest::prelude::*;

        const TARGETS: &[&str] = &[
            "203.0.113.1",
            "203.0.113.2",
            "203.0.113.0/24",
            "2001:db8::1",
        ];

        #[derive(Clone, Debug)]
        enum Op {
            Signal {
                node: usize,
                t: usize,
                event: u8,
            },
            Retract {
                node: usize,
                t: usize,
                event: u8,
            },
            /// One of `from`'s claims, or its retraction list, goes on the wire.
            Send {
                from: usize,
                k: usize,
                retractions: bool,
            },
            /// A message on the wire arrives at `to`; it stays on the wire (it may arrive again).
            Arrive {
                to: usize,
                m: usize,
            },
            Tick {
                secs: u64,
            },
        }

        #[derive(Clone, Debug)]
        enum Msg {
            Claim(usize, Claim),
            Retractions(usize, u64, Vec<ClaimId>),
        }

        /// Dense on purpose: few targets and event ids, so signals, sends, arrivals and
        /// retractions meet on the same claims within 1024 cases.
        fn op() -> impl Strategy<Value = Op> {
            prop_oneof![
                3 => (0..3usize, 0..TARGETS.len(), 0..2u8)
                    .prop_map(|(node, t, event)| Op::Signal { node, t, event }),
                2 => (0..3usize, 0..TARGETS.len(), 0..2u8)
                    .prop_map(|(node, t, event)| Op::Retract { node, t, event }),
                3 => (0..3usize, 0..4usize, any::<bool>())
                    .prop_map(|(from, k, retractions)| Op::Send { from, k, retractions }),
                4 => (0..3usize, 0..16usize).prop_map(|(to, m)| Op::Arrive { to, m }),
                1 => (0..120u64).prop_map(|secs| Op::Tick { secs }),
            ]
        }

        fn pair(
            nodes: &mut [BlockTable<FakeLists>],
            i: usize,
            j: usize,
        ) -> (&mut BlockTable<FakeLists>, &mut BlockTable<FakeLists>) {
            let (low, high) = nodes.split_at_mut(j);
            (&mut low[i], &mut high[0])
        }

        fn repair(nodes: &mut [BlockTable<FakeLists>], now: u64) {
            for (i, j) in [(0, 1), (0, 2), (1, 2)] {
                let (a, b) = pair(nodes, i, j);
                exchange(a, b, now);
            }
        }

        fn view(nodes: &[BlockTable<FakeLists>], now: u64) -> Vec<(Vec<String>, Vec<bool>)> {
            nodes
                .iter()
                .map(|n| {
                    let digests = nodes.iter().map(|i| n.digest_of(i.node_id, now)).collect();
                    let blocked = TARGETS.iter().map(|t| n.is_blocked(ip(t))).collect();
                    (digests, blocked)
                })
                .collect()
        }

        fn run(ops: Vec<Op>) -> Result<(), TestCaseError> {
            let mut nodes = vec![table(1, 64), table(2, 64), table(3, 64)];
            let mut wire: Vec<Msg> = Vec::new();
            let mut now = T0;
            for op in ops {
                match op {
                    Op::Signal { node, t, event } => {
                        let id = event.to_string();
                        let _ = signal(&mut nodes[node], "ids", &id, TARGETS[t], now, None);
                    }
                    Op::Retract { node, t, event } => {
                        let id = event.to_string();
                        let _ = nodes[node].retract_detection("ids", &id, ip(TARGETS[t]), now);
                    }
                    Op::Send {
                        from,
                        k,
                        retractions,
                    } => {
                        let (claims, ids) = nodes[from].snapshot(now);
                        if retractions {
                            wire.push(Msg::Retractions(from, nodes[from].node_id, ids));
                        } else if let Some(claim) = claims.get(k).cloned() {
                            wire.push(Msg::Claim(from, claim));
                        }
                    }
                    Op::Arrive { to, m } if !wire.is_empty() => {
                        match wire[m % wire.len()].clone() {
                            Msg::Claim(from, claim) if from != to => {
                                let _ = nodes[to].adopt(claim, true, now);
                            }
                            Msg::Retractions(from, issuer, ids) if from != to => {
                                nodes[to].retract(issuer, &ids, now);
                            }
                            _ => {}
                        }
                    }
                    Op::Arrive { .. } => {}
                    Op::Tick { secs } => {
                        now += secs * S;
                        for n in nodes.iter_mut() {
                            n.tick(now);
                        }
                    }
                }
            }
            repair(&mut nodes, now);
            prop_assert!(
                converged(&[&nodes[0], &nodes[1], &nodes[2]], now),
                "a view differs from its issuer after one repair"
            );
            let first = view(&nodes, now);
            for other in &first[1..] {
                prop_assert_eq!(
                    &other.1,
                    &first[0].1,
                    "the same addresses are blocked everywhere"
                );
            }
            repair(&mut nodes, now);
            prop_assert_eq!(view(&nodes, now), first, "a second repair changes nothing");
            Ok(())
        }

        proptest! {
            #![proptest_config(ProptestConfig {
                cases: std::env::var("SOKOL_FUZZ_CASES").ok().and_then(|v| v.parse().ok()).unwrap_or(1024),
                max_shrink_iters: 4096,
                ..ProptestConfig::default()
            })]
            #[test]
            fn one_repair_is_a_fixed_point_of_any_delivery_history(ops in prop::collection::vec(op(), 1..40)) {
                run(ops)?;
            }
        }
    }

    /// Three nodes whose clocks differ by up to what the mesh admits (NC-CLOCK-SKEW) and are set
    /// anew within one span of it (past that: `a_clock_set_back_while_a_claim_is_held_costs_one_snapshot`), one of them with little room for the others' claims, after any
    /// history of detections, retractions, lost messages and time passing: once each has every
    /// other's snapshot, no settled digest differs, whichever clock reads it and however late
    /// within NC-DIGEST-MARGIN. With the plain digest one claim ending in between is enough to
    /// differ, and the snapshot then asked for cannot change it.
    mod apart {
        use super::*;
        use crate::mesh_sync::DIGEST_MARGIN_MS;
        use common::replay::MAX_CLOCK_SKEW_MS;
        use proptest::prelude::*;

        #[derive(Clone, Debug)]
        enum Op {
            Signal {
                node: usize,
                t: usize,
                event: u8,
                ttl: u64,
            },
            Retract {
                node: usize,
                t: usize,
                event: u8,
            },
            Exchange {
                from: usize,
                to: usize,
            },
            Pass {
                ms: u64,
            },
            /// The node's wall clock is set to this far ahead of true time.
            Set {
                node: usize,
                ahead: u64,
            },
        }

        fn op() -> impl Strategy<Value = Op> {
            prop_oneof![
                1 => (0..3usize, 0..=MAX_CLOCK_SKEW_MS)
                    .prop_map(|(node, ahead)| Op::Set { node, ahead }),
                4 => (0..3usize, 0..6usize, 0..3u8, 1..180u64)
                    .prop_map(|(node, t, event, ttl)| Op::Signal { node, t, event, ttl }),
                1 => (0..3usize, 0..6usize, 0..3u8)
                    .prop_map(|(node, t, event)| Op::Retract { node, t, event }),
                2 => (0..3usize, 0..3usize).prop_map(|(from, to)| Op::Exchange { from, to }),
                2 => (0..40_000u64).prop_map(|ms| Op::Pass { ms }),
            ]
        }

        fn target(t: usize) -> String {
            format!("203.0.113.{t}")
        }

        /// `from`'s snapshot, taken by its clock, is applied by `to` on its own.
        fn send(nodes: &mut [BlockTable<FakeLists>], from: usize, to: usize, at: &[u64]) {
            if from == to {
                return;
            }
            let (claims, ids) = nodes[from].snapshot(at[from]);
            let issuer = nodes[from].node_id;
            for c in claims {
                nodes[to].adopt(c, true, at[to]);
            }
            nodes[to].retract(issuer, &ids, at[to]);
        }

        proptest! {
            #![proptest_config(ProptestConfig {
                cases: std::env::var("SOKOL_FUZZ_CASES").ok().and_then(|v| v.parse().ok()).unwrap_or(1024),
                max_shrink_iters: 4096,
                ..ProptestConfig::default()
            })]
            #[test]
            fn a_settled_digest_differs_for_no_clock_and_no_delay_the_mesh_admits(
                ops in prop::collection::vec(op(), 1..40),
                ahead in prop::array::uniform3(0..=MAX_CLOCK_SKEW_MS),
                late in 0..=DIGEST_MARGIN_MS - MAX_CLOCK_SKEW_MS,
                set in prop::option::of((0..3usize, 0..=MAX_CLOCK_SKEW_MS)),
            ) {
                // The third keeps two claims of each peer and refuses the rest.
                let two = Envelope { max_known: 2, ..Envelope::unlimited(POLICY.max) };
                let full = limited(3, Envelope::unlimited(POLICY.max), &[(1, two), (2, two)]);
                let mut nodes = vec![table(1, 64), table(2, 64), full];
                let set_clock = |n: &mut BlockTable<FakeLists>, node: usize, to: u64| {
                    n.set_clock_offset(to as i64 - ahead[node] as i64);
                };
                let mut now = T0;
                let clocks = |now: u64| ahead.map(|a| now + a);
                for op in ops {
                    let at = clocks(now);
                    match op {
                        Op::Signal { node, t, event, ttl } => {
                            signal(&mut nodes[node], "ids", &event.to_string(), &target(t), at[node], Some(ttl));
                        }
                        Op::Retract { node, t, event } => {
                            let _ = nodes[node].retract_detection("ids", &event.to_string(), ip(&target(t)), at[node]);
                        }
                        Op::Exchange { from, to } => send(&mut nodes, from, to, &at),
                        Op::Set { node, ahead } => set_clock(&mut nodes[node], node, ahead),
                        Op::Pass { ms } => {
                            now += ms;
                            for (n, at) in nodes.iter_mut().zip(clocks(now)) {
                                n.tick(at);
                            }
                        }
                    }
                }
                let at = clocks(now);
                for from in 0..3 {
                    for to in 0..3 {
                        send(&mut nodes, from, to, &at);
                    }
                }
                let sent: Vec<(u64, String)> =
                    nodes.iter().zip(at).map(|(n, at)| n.settled_digest(at)).collect();
                if let Some((node, to)) = set {
                    set_clock(&mut nodes[node], node, to);
                }
                let had: Vec<usize> = (1..=2).map(|i| nodes[2].refused.get(&i).map_or(0, HashMap::len)).collect();
                let read = clocks(now + late);
                for (n, at) in nodes.iter_mut().zip(read) {
                    n.tick(at);
                }
                for (i, (at_ms, digest)) in sent.iter().enumerate() {
                    for (j, reader) in nodes.iter().enumerate() {
                        // A claim that ended since made room: this node asks for what it refused.
                        if j == 2 && i < 2 && had[i] > 0 && reader.no_room_for(i as u64 + 1).is_none() {
                            continue;
                        }
                        let ids = reader.settled_ids_of(i as u64 + 1, *at_ms, read[j]);
                        prop_assert_eq!(&digest_from(ids), digest, "node {} reads node {}", j + 1, i + 1);
                    }
                }
            }
        }
    }

    /// What a retraction answers follows from the times, not from whether the second's tick has
    /// already dropped a reason that ran out.
    #[test]
    fn a_reason_that_ran_out_holds_nothing_before_the_tick_either() {
        for ticked in [false, true] {
            for (late, want) in [(4_999, "still_held"), (5_000, "not_holding")] {
                let mut t = table(1, 64);
                let net = ip("203.0.113.9");
                t.detect(net, "x", T0, None, None);
                t.detect(
                    net,
                    "x",
                    T0,
                    Some(("ids", "1")),
                    Some(Duration::from_secs(5)),
                );
                if ticked {
                    t.tick(T0 + late);
                }
                let got = t.retract_detection("ids", "1", net, T0 + late);
                assert_eq!(got.label(), want, "ticked {ticked}, {late} ms");
                assert!(t.is_blocked(net), "the other reason still holds it");
            }
        }
    }

    /// A repeated attacker is not started over by a restart (ADR-0003): the count comes back, for
    /// 24 h from the last block and no longer. A clock that reads early at the restart does not
    /// stretch that: a time still to come counts as now. A file without counts has none.
    #[test]
    fn a_restart_keeps_the_count_of_repeated_blocks_for_its_24_hours() {
        let ttl = |t: &mut BlockTable<FakeLists>, now: u64| {
            detect(t, "203.0.113.9", now).expires_ms.unwrap() - now
        };
        let mut t = table(1, 64);
        assert_eq!(ttl(&mut t, T0), 60 * S);
        let last = T0 + 100 * S;
        assert_eq!(ttl(&mut t, last), 120 * S);
        let file = serde_json::to_vec(&t.take_persisted(last)).unwrap();
        let day = ms(STRIKE_MEMORY);
        let early = last - 7200 * S;
        for (read, repeat, want) in [
            (last + S, last + S + 300 * S, 240),
            (last + S, last + day, 240),
            (last + S, last + day + 1, 60),
            (early, early + day, 240),
            (early, early + day + 1, 60),
        ] {
            let mut r = table(1, 64);
            r.restore(serde_json::from_slice(&file).unwrap(), |_| true, read);
            r.tick(repeat);
            assert_eq!(
                ttl(&mut r, repeat),
                want * S,
                "read {read}, repeated {repeat}"
            );
        }
        let forgotten = t.take_persisted(last + day + 1);
        assert!(
            forgotten.strikes.is_empty(),
            "a count past its day is not written"
        );
        assert_eq!(t.take_persisted(last + day).strikes.len(), 1);
        let mut old: serde_json::Value = serde_json::from_slice(&file).unwrap();
        old.as_object_mut().unwrap().remove("strikes");
        let mut r = table(1, 64);
        r.restore(serde_json::from_value(old).unwrap(), |_| true, last + S);
        assert_eq!(ttl(&mut r, last + 300 * S), 60 * S);
    }

    /// A repeat counts on disk also where nothing else changes: a longer block stands, the detector
    /// names no event, and the memory of reasons is full (antigravity, dbec28047cec).
    #[test]
    fn a_repeat_with_no_room_for_its_reason_is_still_saved() {
        let mut t = table(1, 64);
        t.support_reasons = MAX_SUPPORT_REASONS;
        let long = signal(&mut t, "ids", "1", "203.0.113.9", T0, Some(600)).unwrap();
        let mut file = t.take_persisted(T0);
        for repeat in 1..=2 {
            let now = T0 + repeat * S;
            assert_eq!(
                detect(&mut t, "203.0.113.9", now).id(),
                long.claim.id(),
                "the longer block stands"
            );
            assert!(t.support.is_empty(), "no room for a reason");
            if t.dirty() {
                file = t.take_persisted(now);
            }
        }
        let mut r = table(1, 64);
        r.restore(file, |_| true, T0 + 3 * S);
        let later = T0 + 700 * S;
        for (t, which) in [(&mut t, "steady"), (&mut r, "restarted")] {
            t.tick(later);
            let end = detect(t, "203.0.113.9", later).expires_ms.unwrap();
            assert_eq!(end - later, 240 * S, "the third of its count, {which}");
        }
    }

    /// What the node forgets after its 24 h leaves the file too, at the tick and to the millisecond;
    /// otherwise a start by an early clock would remember it for a day more.
    #[test]
    fn a_count_and_an_event_past_their_day_leave_the_state_file() {
        let day = ms(STRIKE_MEMORY);
        let mut struck = table(1, 64);
        struck.strike(ip("203.0.113.9"), T0);
        let mut told = table(1, 64);
        assert!(told.first_sighting("ids", "1", T0));
        for (mut t, what) in [(struck, "a count"), (told, "an event")] {
            assert!(t.dirty(), "{what}");
            t.take_persisted(T0);
            t.tick(T0 + day);
            assert!(!t.dirty(), "{what} is kept for its day");
            t.tick(T0 + day + 1);
            assert!(t.dirty(), "{what} is forgotten");
            let left = t.take_persisted(T0 + day + 1);
            assert!(left.strikes.is_empty() && left.events.is_empty());
            t.tick(T0 + day + 2);
            assert!(!t.dirty(), "once");
        }
    }

    /// A count past its 24 h is not taken back by a restart either, and leaves the file; one within
    /// them stays and makes no write (antigravity on 57839560e1d5).
    #[test]
    fn a_count_a_restart_finds_over_is_forgotten_and_leaves_the_state_file() {
        let day = ms(STRIKE_MEMORY);
        for (now, over) in [(T0 + day, false), (T0 + day + 1, true)] {
            let mut t = table(1, 64);
            t.strike(ip("203.0.113.8"), T0);
            t.strike(ip("203.0.113.9"), T0 + S);
            let mut r = table(1, 64);
            r.restore(t.take_persisted(T0 + S), |_| true, now);
            assert_eq!(r.strike_memory().0, if over { 1 } else { 2 }, "{now}");
            assert_eq!(r.dirty(), over, "{now}");
        }
    }

    /// What a restart finds over leaves the file as well, though the node that starts remembers
    /// none of it: the next start may be by an early clock, and would take it back (Codex on
    /// #213). What is not over makes no write.
    #[test]
    fn what_a_restart_finds_over_leaves_the_state_file() {
        let saved = |what: &str| {
            let mut t = table(1, 64);
            let net = ip("203.0.113.9");
            match what {
                "an event" => assert!(t.first_sighting("ids", "1", T0)),
                "a reason" => t.note_support(net, None, Some(T0 + 60 * S)),
                _ => {
                    t.add_local(net, ClaimKind::Detector, "test", T0).unwrap();
                }
            }
            let mut file = t.take_persisted(T0);
            if what == "a block" || what == "a lease" {
                file.support.clear();
                file.strikes.clear();
            }
            if what == "a lease" {
                let end = T0 + 60 * S;
                file.peer_ends = vec![(file.claims.remove(0).id(), end, Some(end))];
            }
            file
        };
        for what in ["an event", "a reason", "a block", "a lease"] {
            let restarted = |now: u64| {
                let mut r = table(1, 64);
                r.restore(saved(what), |_| true, now);
                r
            };
            let kept = |file: &Persisted| {
                file.events.len() + file.support.len() + file.claims.len() + file.peer_ends.len()
            };
            let mut soon = restarted(T0 + S);
            // A reason taken back is noted anew, which marks the table by itself.
            assert_eq!(soon.dirty(), what == "a reason", "{what} is not over");
            assert_eq!(kept(&soon.take_persisted(T0 + S)), 1, "{what}");
            let late = T0 + 40 * ms(EVENT_MEMORY);
            let mut r = restarted(late);
            assert!(r.dirty(), "{what} is over");
            assert_eq!(kept(&r.take_persisted(late)), 0, "{what}");
        }
    }

    /// A source that takes a place among the told-apart ones is saved with it, also when its
    /// reason is not (Codex on #213): else the next source gets the place after a restart.
    #[test]
    fn a_source_first_heard_is_saved_though_its_reason_finds_no_room() {
        let mut t = table(1, 64);
        t.support_reasons = MAX_SUPPORT_REASONS;
        signal(&mut t, "s0", "1", "203.0.113.9", T0, Some(600)).unwrap();
        let hear = |t: &mut BlockTable<FakeLists>, name: &str| {
            t.take_persisted(T0);
            let ttl = Some(Duration::from_secs(10));
            let got = t.detect_from(ip("203.0.113.9"), "test", T0 + S, Some(name), None, ttl);
            assert!(matches!(got, Detected::Added(_)));
            t.dirty()
        };
        assert!(hear(&mut t, "a"), "a new name");
        assert!(!hear(&mut t, "a"), "a known one");
        let names = t.take_persisted(T0 + S).sources;
        assert_eq!(names, ["s0", "a"]);
    }

    /// A reason dropped because it ran out leaves the file, as at a tick, which finds it no more.
    #[test]
    fn a_reason_that_ran_out_before_a_tick_leaves_the_state_file() {
        let mut t = table(1, 64);
        let net = ip("203.0.113.9");
        t.note_support(net, None, Some(T0 + S));
        t.take_persisted(T0);
        t.forget_ended_support(net, T0);
        assert!(!t.dirty(), "it still runs");
        t.forget_ended_support(net, T0 + S);
        assert!(t.dirty(), "it ran out");
    }

    /// The end of one reason of a block that other reasons keep is saved at the tick that finds it.
    #[test]
    fn a_reason_over_at_a_tick_leaves_the_state_file_though_its_block_holds() {
        let mut t = table(1, 64);
        assert!(signal(&mut t, "a", "short", "203.0.113.9", T0, Some(2)).is_some());
        assert!(signal(&mut t, "a", "long", "203.0.113.9", T0, Some(600)).is_some());
        t.tick(T0);
        t.take_persisted(T0);
        t.tick(T0 + S);
        assert!(!t.dirty(), "both still run");
        t.tick(T0 + 3 * S);
        assert_eq!(t.support_reasons, 1);
        assert!(t.dirty(), "one is over");
    }

    /// A stopping node writes what it remembers for a time again, whichever kind it is; one that
    /// remembers nothing writes nothing.
    #[test]
    fn a_stopping_node_renews_the_times_it_saves() {
        let mut t = table(1, 64);
        t.renew_times();
        assert!(!t.dirty(), "nothing is remembered");
        let mut struck = table(1, 64);
        struck.strike(ip("203.0.113.9"), T0);
        let mut told = table(1, 64);
        assert!(told.first_sighting("ids", "1", T0));
        let mut held = table(1, 64);
        held.note_support(ip("203.0.113.9"), None, Some(T0 + 60 * S));
        for (mut t, what) in [(struck, "a count"), (told, "an event"), (held, "a reason")] {
            t.take_persisted(T0);
            assert!(!t.dirty());
            t.renew_times();
            assert!(t.dirty(), "{what}");
        }
    }

    /// A file written long after the last strike: what was over of its 24 h then is over, also
    /// when the clock at the restart reads earlier than the write (Codex on #197).
    #[test]
    fn an_early_clock_at_a_restart_gives_no_strike_or_event_back_its_spent_hours() {
        let day = ms(STRIKE_MEMORY);
        let hour = 3600 * S;
        let net = ip("203.0.113.9");
        for (spent, back) in [(23 * hour, 2 * hour), (hour, 0), (day, 5 * hour), (0, hour)] {
            for (more, want) in [(day - spent, 2), (day - spent + 1, 1)] {
                let mut t = table(1, 64);
                t.strike(net, T0);
                assert!(t.first_sighting("ids", "1", T0));
                let file = serde_json::to_vec(&t.take_persisted(T0 + spent)).unwrap();
                let read = T0 + spent - back;
                let mut r = table(1, 64);
                r.restore(serde_json::from_slice(&file).unwrap(), |_| true, read);
                r.tick(read + more);
                assert_eq!(
                    r.strike(net, read + more),
                    want,
                    "written {spent} ms after the strike, read {back} ms early, {more} ms later"
                );
                assert_eq!(
                    r.first_sighting("ids", "1", read + more),
                    want == 1,
                    "the event: {spent}, {back}, {more}"
                );
            }
        }
    }

    /// The same where the clock starts at 1970, before what the file remembers, and over a second
    /// such start: the 23 h spent stay spent (Codex on #197).
    #[test]
    fn a_clock_that_starts_at_1970_gives_no_strike_or_event_back_its_spent_hours() {
        let day = ms(STRIKE_MEMORY);
        let spent = 23 * 3600 * S;
        let net = ip("203.0.113.9");
        let read = |file: &[u8]| crate::state_input::parse(file).unwrap();
        for boot in [0, 5 * S, day - spent, day, day + 1] {
            for (more, want) in [(day - spent, 2), (day - spent + 1, 1)] {
                let mut t = table(1, 64);
                t.strike(net, T0);
                assert!(t.first_sighting("ids", "1", T0));
                let first = serde_json::to_vec(&t.take_persisted(T0 + spent)).unwrap();
                for ran in [None, Some(0), Some(600 * S)] {
                    let mut r = table(1, 64);
                    r.restore(read(&first), |_| true, boot);
                    if let Some(ran) = ran {
                        let second = r.take_persisted(boot + ran);
                        assert_eq!(second.past_shift_ms, day.saturating_sub(boot + ran));
                        let second = serde_json::to_vec(&second).unwrap();
                        let names = |b: &[u8]| String::from_utf8_lossy(b).contains("past_shift_ms");
                        assert!(!names(&first), "left out where it is zero");
                        assert_eq!(names(&second), boot + ran < day);
                        r = table(1, 64);
                        r.restore(read(&second), |_| true, boot);
                    }
                    let at = boot + more - ran.unwrap_or(0);
                    r.tick(at);
                    assert_eq!(r.strike(net, at), want, "start {boot}, {more}, {ran:?}");
                    assert_eq!(
                        r.first_sighting("ids", "1", at),
                        want == 1,
                        "the event: start {boot}, {more}, {ran:?}"
                    );
                }
            }
        }
    }

    /// A board without a clock of its own starts at 1970 every time. The second start reads a file
    /// the first one wrote, by which the signed end is decades away: the block still ends within
    /// its own length.
    #[test]
    fn a_block_restored_twice_by_a_clock_far_behind_ends_within_its_length() {
        let net = ip("203.0.113.9");
        let mut t = table(1, 64);
        detect(&mut t, "203.0.113.9", T0 + 1_000_000 * S);
        let mut file = serde_json::to_vec(&t.take_persisted(T0 + 1_000_020 * S)).unwrap();
        for start in 1..4 {
            let boot = 5 * S;
            let mut r = table(1, 64);
            r.restore(serde_json::from_slice(&file).unwrap(), |_| true, boot);
            r.tick(boot);
            assert!(r.is_blocked(net), "start {start}");
            file = serde_json::to_vec(&r.take_persisted(boot + S)).unwrap();
            let left = if start == 1 { 40 } else { 61 };
            r.tick(boot + left * S - 1);
            assert!(r.is_blocked(net), "start {start}");
            r.tick(boot + left * S);
            assert!(!r.is_blocked(net), "start {start}: {left} s after it");
        }
    }

    /// At the bound a restarted node forgets the target the other would forget, also among
    /// strikes of one millisecond (Codex on #197).
    #[test]
    fn a_restart_keeps_which_target_is_forgotten_next() {
        let mut t = table(1, 64);
        let n = MAX_STRIKES;
        for i in [1, 0].into_iter().chain(2..n) {
            t.strike(net_of(i), T0 + (i / 4) as u64);
        }
        t.strike(net_of(2), T0 + n as u64);
        let now = T0 + 200 * S;
        let mut saved = t.take_persisted_unsorted(now);
        saved.sort();
        assert_eq!(saved.strikes.len(), MAX_STRIKES, "one entry a target");
        let file = serde_json::to_vec(&saved).unwrap();
        let mut r = table(1, 64);
        r.restore(serde_json::from_slice(&file).unwrap(), |_| true, now);
        for (step, i) in (n..n + 6).enumerate() {
            let left = |t: &mut BlockTable<FakeLists>| {
                t.strike(net_of(i), now);
                [1, 0, 3, 4, 5, 6, 2].map(|i| t.strikes.contains_key(&net_of(i)))
            };
            let live = left(&mut t);
            assert_eq!(live, left(&mut r), "after {} more", step + 1);
            assert_eq!(live, [0, 1, 2, 3, 4, 5, 6].map(|k| k > step || k == 6));
        }
        assert_eq!(t.strike_memory(), (MAX_STRIKES, 6));
    }

    /// ADR-0007: what one peer sends changes nothing between the others. Two nodes live one
    /// history of their own detections, an operator, and an honest peer (3); one of them also
    /// hears a hostile peer (2), which sends any claim in its own name and takes back any id,
    /// the others' included. Both give the same answers, hold the same claims of nodes 1 and 3,
    /// and block the same targets, but for those the hostile peer itself claims.
    mod hostile {
        use super::*;
        use proptest::prelude::*;

        const TARGETS: &[&str] = &[
            "203.0.113.1",
            "203.0.113.2",
            "203.0.113.3",
            "198.51.96.0/20",
            "2001:db8::1",
        ];

        #[derive(Clone, Debug)]
        enum Op {
            /// A detection of node 1 or, sent on to it, of node 3.
            Signal {
                own: bool,
                event: u8,
                t: usize,
                ttl: u64,
            },
            Retract {
                own: bool,
                event: u8,
                t: usize,
            },
            /// Node 3's snapshot.
            Sync,
            Ban {
                t: usize,
            },
            Lift {
                t: usize,
            },
            Pass {
                ms: u64,
            },
            Restart,
            /// The hostile peer's claim, ending or not.
            Claim {
                t: usize,
                ttl: Option<u64>,
            },
            /// The hostile peer takes back one of the ids ever seen, or a later one of node 3.
            TakeBack {
                nth: usize,
            },
        }

        fn op() -> impl Strategy<Value = Op> {
            let t = 0..TARGETS.len();
            prop_oneof![
                5 => (any::<bool>(), 0..4u8, t.clone(), 1..900u64)
                    .prop_map(|(own, event, t, ttl)| Op::Signal { own, event, t, ttl }),
                3 => (any::<bool>(), 0..4u8, t.clone())
                    .prop_map(|(own, event, t)| Op::Retract { own, event, t }),
                2 => Just(Op::Sync),
                1 => t.clone().prop_map(|t| Op::Ban { t }),
                1 => t.clone().prop_map(|t| Op::Lift { t }),
                3 => (0..400_000u64).prop_map(|ms| Op::Pass { ms }),
                1 => Just(Op::Restart),
                5 => (t, prop::option::of(1..900u64)).prop_map(|(t, ttl)| Op::Claim { t, ttl }),
                4 => (0..64usize).prop_map(|nth| Op::TakeBack { nth }),
            ]
        }

        fn node() -> BlockTable<FakeLists> {
            let few = Envelope {
                max_active: 2,
                max_known: 4,
                ..Envelope::unlimited(POLICY.max)
            };
            limited(1, Envelope::unlimited(POLICY.max), &[(2, few)])
        }

        /// Node 3's claim as `t` takes it: what holds it back, if anything.
        fn take(t: &mut BlockTable<FakeLists>, c: &Claim, now: u64) -> String {
            match t.adopt(c.clone(), true, now) {
                Adoption::Enforced | Adoption::Held("already blocked") => "blocks".into(),
                // The hostile peer's vote may complete a quorum, as any node's may (ADR-0007).
                Adoption::Held("quorum") => "blocks".into(),
                other => format!("{other:?}"),
            }
        }

        proptest! {
            #![proptest_config(ProptestConfig {
                cases: std::env::var("SOKOL_FUZZ_CASES").ok().and_then(|v| v.parse().ok()).unwrap_or(2048),
                max_shrink_iters: 8192,
                ..ProptestConfig::default()
            })]
            #[test]
            fn a_hostile_peer_changes_nothing_between_the_others(
                ops in prop::collection::vec(op(), 1..60),
            ) {
                let (mut calm, mut hears, mut third) = (node(), node(), table(3, 64));
                let (mut now, mut seen) = (T0, Vec::<ClaimId>::new());
                for (n, op) in ops.iter().enumerate() {
                    now += 1; // two claims of one node on one target are two claims
                    let (mut a, mut b) = (String::new(), String::new());
                    match op {
                        Op::Signal { own, event, t, ttl } => {
                            let (event, ttl) = (event.to_string(), Some(*ttl));
                            if *own {
                                let mut go = |x: &mut BlockTable<FakeLists>| {
                                    let added = signal(x, "ids", &event, TARGETS[*t], now, ttl);
                                    let id = added.as_ref().map(|y| y.claim.id());
                                    seen.extend(id.clone());
                                    format!("{:?}", added.map(|y| (id, y.ttl, y.new)))
                                };
                                (a, b) = (go(&mut calm), go(&mut hears));
                            } else if let Some(x) =
                                signal(&mut third, "ids", &event, TARGETS[*t], now, ttl)
                            {
                                seen.push(x.claim.id());
                                // Every other one is lost on its way and comes with a snapshot.
                                if n % 2 == 0 {
                                    a = take(&mut calm, &x.claim, now);
                                    b = take(&mut hears, &x.claim, now);
                                }
                            }
                        }
                        Op::Retract { own, event, t } => {
                            let (event, at) = (event.to_string(), ip(TARGETS[*t]));
                            if *own {
                                let go = |x: &mut BlockTable<FakeLists>| {
                                    match x.retract_detection("ids", &event, at, now) {
                                        DetectorRetraction::Lifted { retracted, reissued, .. } => {
                                            format!("{retracted:?} {reissued:?}")
                                        }
                                        other => other.label().into(),
                                    }
                                };
                                (a, b) = (go(&mut calm), go(&mut hears));
                            } else if let DetectorRetraction::Lifted { retracted, .. } =
                                third.retract_detection("ids", &event, at, now)
                            {
                                calm.retract(3, &retracted, now);
                                hears.retract(3, &retracted, now);
                            }
                        }
                        Op::Sync => {
                            let (claims, ids) = third.snapshot(now);
                            for c in &claims {
                                a += &take(&mut calm, c, now);
                                b += &take(&mut hears, c, now);
                            }
                            calm.retract(3, &ids, now);
                            hears.retract(3, &ids, now);
                        }
                        Op::Ban { t } => {
                            for x in [&mut calm, &mut hears] {
                                let _ = x.add_local(ip(TARGETS[*t]), ClaimKind::Operator, "op", now);
                            }
                        }
                        Op::Lift { t } => {
                            // The same decision on both nodes, also where only the hostile
                            // peer's claim (or its vote for a wide prefix) had blocked.
                            let own = |l: Lifted| {
                                let mut ids = l.retracted;
                                ids.sort();
                                format!("{ids:?}")
                            };
                            let net = ip(TARGETS[*t]);
                            match (calm.lift(net, now), hears.lift(net, now)) {
                                (Ok(x), Ok(y)) => (a, b) = (own(x), own(y)),
                                (Err(_), Ok(_)) => calm.lift_recorded(net, now),
                                (Err(x), Err(y)) => (a, b) = (format!("{x:?}"), format!("{y:?}")),
                                (Ok(_), Err(y)) => (a, b) = ("lifted".into(), format!("{y:?}")),
                            }
                        }
                        Op::Pass { ms } => {
                            now += ms;
                            for x in [&mut calm, &mut hears, &mut third] {
                                x.tick(now);
                            }
                        }
                        Op::Restart => {
                            for x in [&mut calm, &mut hears] {
                                let file = x.take_persisted(now);
                                *x = node();
                                x.restore(file, |_| true, now);
                                x.tick(now);
                            }
                        }
                        Op::Claim { t, ttl } => {
                            let mut c = peer_claim(2, TARGETS[*t], now);
                            c.expires_ms = ttl.map(|s| now + s * S);
                            seen.push(c.id());
                            hears.adopt(c, true, now);
                        }
                        Op::TakeBack { nth } => {
                            if let Some(id) = seen.iter().rev().nth(*nth % seen.len().max(1)) {
                                hears.retract(2, std::slice::from_ref(id), now);
                            }
                        }
                    }
                    prop_assert_eq!(a, b, "answers at step {} {:?}: without, with", n, op);
                    for issuer in [1, 3] {
                        let ids = |x: &BlockTable<FakeLists>| {
                            let mut ids = x.digest_ids_of(issuer, now);
                            ids.sort();
                            ids
                        };
                        prop_assert_eq!(
                            ids(&calm), ids(&hears), "claims of {} after step {} {:?}", issuer, n, op
                        );
                    }
                    let theirs = |net: &IpNet| hears.claims.values().any(|h| {
                        h.claim.issuer == 2 && h.net == *net
                    });
                    for net in TARGETS.iter().map(|t| ip(t)) {
                        // An entry whose claims ran out since the last tick blocks for no one: what the
                        // peer takes back may settle its target sooner than the tick does.
                        let blocks = |x: &BlockTable<FakeLists>| x.is_blocked(net) && x.wanted(&net, now);
                        let (was, is) = (blocks(&calm), blocks(&hears));
                        prop_assert!(
                            was == is || (is && theirs(&net)),
                            "{} after step {} {:?}: blocked {} without the peer, {} with",
                            net, n, op, was, is
                        );
                    }
                }
            }
        }
    }

    /// A restart changes no later answer (ADR-0004, ADR-0019): of two nodes with one history of
    /// detector events, their retractions, operator bans, lifts and flushes, one restarted at any
    /// moments from the state it last saved, each blocks the same targets, gives every event
    /// and every retraction the same answer, and has the same own claims.
    mod restarted {
        use super::*;
        use proptest::prelude::*;

        const TARGETS: &[&str] = &[
            "203.0.113.1",
            "203.0.113.2",
            "203.0.113.0/24",
            "2001:db8::1",
        ];

        #[derive(Clone, Debug)]
        enum Op {
            Signal {
                source: bool,
                event: Option<u8>,
                t: usize,
                ttl: Option<u64>,
            },
            Retract {
                source: bool,
                event: u8,
                t: usize,
            },
            Ban {
                t: usize,
            },
            Lift {
                t: usize,
            },
            FlushDetector,
            Pass {
                ms: u64,
            },
            Restart,
        }

        fn op() -> impl Strategy<Value = Op> {
            let t = 0..TARGETS.len();
            prop_oneof![
                6 => (any::<bool>(), prop::option::weighted(0.8, 0..4u8), t.clone(), prop::option::weighted(0.8, 1..900u64))
                    .prop_map(|(source, event, t, ttl)| Op::Signal { source, event, t, ttl }),
                4 => (any::<bool>(), 0..4u8, t.clone()).prop_map(|(source, event, t)| Op::Retract { source, event, t }),
                1 => t.clone().prop_map(|t| Op::Ban { t }),
                1 => t.prop_map(|t| Op::Lift { t }),
                1 => Just(Op::FlushDetector),
                3 => prop_oneof![9 => 0..400_000u64, 1 => 0..50 * 3_600_000u64].prop_map(|ms| Op::Pass { ms }),
                3 => Just(Op::Restart),
            ]
        }

        fn name(source: bool) -> &'static str {
            if source {
                "ids"
            } else {
                "lapi"
            }
        }

        /// What the node answers; without `ids`, which name the time a claim was issued at, what
        /// two nodes with different clocks answer alike.
        fn step(t: &mut BlockTable<FakeLists>, op: &Op, now: u64, ids: bool) -> String {
            match op {
                Op::Signal {
                    source,
                    event,
                    t: i,
                    ttl,
                } => {
                    let event = event.map(|e| e.to_string());
                    let event = event.as_deref().map(|e| (name(*source), e));
                    match t.detect(
                        ip(TARGETS[*i]),
                        "test",
                        now,
                        event,
                        ttl.map(Duration::from_secs),
                    ) {
                        Detected::Duplicate => "duplicate".into(),
                        Detected::Added(a) if !ids => format!("added {:?} new {}", a.ttl, a.new),
                        Detected::Added(a) => {
                            format!("added {} {:?} new {}", a.claim.id(), a.ttl, a.new)
                        }
                        Detected::Refused(why) => why.to_string(),
                    }
                }
                Op::Retract {
                    source,
                    event,
                    t: i,
                } => {
                    let event = event.to_string();
                    let r = t.retract_detection(name(*source), &event, ip(TARGETS[*i]), now);
                    if ids {
                        format!("{r:?}")
                    } else {
                        r.label().into()
                    }
                }
                Op::Ban { t: i } => {
                    match t.add_local(ip(TARGETS[*i]), ClaimKind::Operator, "op", now) {
                        Ok(a) => {
                            if ids {
                                a.claim.id()
                            } else {
                                String::new()
                            }
                        }
                        Err(why) => format!("{why:?}"),
                    }
                }
                Op::Lift { t: i } => match t.lift(ip(TARGETS[*i]), now) {
                    Ok(l) if !ids => format!("{} taken back", l.retracted.len()),
                    Ok(mut l) => {
                        l.retracted.sort();
                        format!("{l:?}")
                    }
                    Err(why) => format!("{why:?}"),
                },
                Op::FlushDetector => {
                    t.flush_detector(now);
                    String::new()
                }
                Op::Pass { .. } | Op::Restart => {
                    let mut ended = t.tick(now);
                    ended.sort();
                    format!("{ended:?}")
                }
            }
        }

        proptest! {
                   #![proptest_config(ProptestConfig {
                       cases: std::env::var("SOKOL_FUZZ_CASES").ok().and_then(|v| v.parse().ok()).unwrap_or(2048),
                       max_shrink_iters: 8192,
                       ..ProptestConfig::default()
                   })]
                   #[test]
                   fn a_restart_at_any_moment_changes_no_later_answer(ops in prop::collection::vec(op(), 1..40)) {
                       let (mut steady, mut other) = (table(1, 64), table(1, 64));
                       let mut file = serde_json::to_vec(&other.take_persisted(T0)).unwrap();
                       let mut now = T0;
                       for (n, op) in ops.iter().enumerate() {
                           if let Op::Pass { ms } = op {
                               now += ms;
                           }
                           if let Op::Restart = op {
                               // As the node: a copy is written only when the durable part changed.
                               if other.dirty() {
                                   file = serde_json::to_vec(&other.take_persisted(now)).unwrap();
                               }
                               other = table(1, 64);
                               other.restore(serde_json::from_slice(&file).unwrap(), |_| true, now);
                               steady.tick(now);
                               other.tick(now);
                           } else {
                               let (a, b) = (step(&mut steady, op, now, true), step(&mut other, op, now, true));
                               prop_assert_eq!(a, b, "step {} {:?}: steady, restarted", n, op);
                           }
                           prop_assert_eq!(&steady.applied, &other.applied, "after step {} {:?}", n, op);
                           prop_assert_eq!(steady.digest(now), other.digest(now), "own claims after step {} {:?}", n, op);
                       }
                   }

                   /// A clock that reads early at a restart changes nothing either (ADR-0017): the time
                   /// a block, a reason, an event or a strike had left when the file was written is the
                   /// time it has left. The file is written at the restart, so no downtime is lost. One
                   /// such restart in a history: a claim is saved with its signed end alone, so a second
                   /// one while the clock is still behind adds the error, up to the claim's length
            /// (ADR-0004).
                   #[test]
                   fn a_restart_with_an_early_clock_changes_no_later_answer(
                       ops in prop::collection::vec(op(), 1..40),
                       early in prop_oneof![3 => 0..3 * 3_600_000u64, 1 => Just(u64::MAX)],
                       at in 0..40usize,
                   ) {
                       let (mut steady, mut other) = (table(1, 64), table(1, 64));
                       let mut now = T0 + 1_000_000 * S;
                       let mut behind = 0;
                       for (n, op) in ops.iter().enumerate() {
                           if let Op::Pass { ms } = op {
                               now += ms;
                           }
                           if matches!(op, Op::Restart) && behind == 0 {
                               let file = serde_json::to_vec(&other.take_persisted(now - behind)).unwrap();
                               if n >= at {
        // Or as a board without a clock: it starts five seconds after 1970.
        behind = early.min(now - 5_000);
        }
                               other = table(1, 64);
                               other.restore(serde_json::from_slice(&file).unwrap(), |_| true, now - behind);
                               steady.tick(now);
                               other.tick(now - behind);
                           } else {
                               let a = step(&mut steady, op, now, false);
                               let b = step(&mut other, op, now - behind, false);
                               prop_assert_eq!(a, b, "step {} {:?}: steady, restarted {} ms behind", n, op, behind);
                           }
                           prop_assert_eq!(&steady.applied, &other.applied, "after step {} {:?}", n, op);
                       }
                   }
               }
    }

    /// The settled digest still shows what was lost: a claim the peer never got, and one its
    /// issuer took back and the peer still holds. It leaves out a claim that ends within
    /// NC-DIGEST-MARGIN, to the millisecond, on both sides alike.
    #[test]
    fn a_settled_digest_shows_a_lost_claim_and_a_lost_retraction_until_they_nearly_end() {
        use crate::mesh_sync::DIGEST_MARGIN_MS;
        let (mut a, mut b) = (table(1, 64), table(2, 64));
        let same = |a: &BlockTable<FakeLists>, b: &BlockTable<FakeLists>, now: u64| {
            let (at_ms, digest) = a.settled_digest(now);
            digest_from(b.settled_ids_of(1, at_ms, now)) == digest
        };
        let lost = signal(&mut a, "ids", "1", "203.0.113.1", T0, Some(300))
            .unwrap()
            .claim;
        let end = lost.expires_ms.unwrap();
        assert!(!same(&a, &b, T0), "a claim the peer never got");
        assert!(!same(&a, &b, end - DIGEST_MARGIN_MS - 1));
        assert!(
            same(&a, &b, end - DIGEST_MARGIN_MS),
            "it ends within the margin"
        );
        b.adopt(lost, true, T0);
        assert!(same(&a, &b, T0));
        a.retract_detection("ids", "1", ip("203.0.113.1"), T0 + S);
        assert!(!same(&a, &b, T0 + S), "a retraction the peer never got");
        assert!(same(&a, &b, end - DIGEST_MARGIN_MS));
    }

    /// Where NC-DIGEST-MARGIN stops: both clocks are set back 29 s, one after the other, while the
    /// claim is held. At each moment they are within NC-CLOCK-SKEW, but the reader gave the claim
    /// its end by a clock that is now 29 s behind, and has ended it. It asks for one snapshot, takes
    /// the claim again to its signed end, and differs no more (Codex on #197).
    #[test]
    fn a_clock_set_back_while_a_claim_is_held_costs_one_snapshot() {
        let (mut a, mut b) = (table(1, 64), table(2, 64));
        b.set_clock_offset(29_000);
        let claim = signal(&mut a, "ids", "1", "203.0.113.1", T0, Some(100))
            .unwrap()
            .claim;
        b.adopt(claim.clone(), true, T0);
        b.set_clock_offset(0);
        a.set_clock_offset(-29_000);
        let taken = T0 + 68 * S;
        let (at_ms, digest) = a.settled_digest(taken);
        let same =
            |b: &BlockTable<FakeLists>, now| digest_from(b.settled_ids_of(1, at_ms, now)) == digest;
        assert!(same(&b, taken));
        let read = taken + 4 * S;
        b.tick(read);
        assert!(
            !b.is_blocked(ip("203.0.113.1")),
            "its hundred seconds from then are over"
        );
        assert!(!same(&b, read));
        let (claims, _) = a.snapshot(read);
        assert_eq!(claims, vec![claim]);
        for c in claims {
            b.adopt(c, true, read);
        }
        for now in [read, T0 + 100 * S - 1] {
            b.tick(now);
            assert!(same(&b, now), "one snapshot was enough");
        }
        b.tick(T0 + 100 * S);
        assert!(!b.is_blocked(ip("203.0.113.1")));
    }

    /// As `a_full_share_of_a_peer_matches_its_digest_until_room_frees`, for the settled digest:
    /// claims refused for want of room count by their ends, and stop counting once room frees.
    #[test]
    fn a_full_share_of_a_peer_matches_its_settled_digest_until_room_frees() {
        use crate::mesh_sync::DIGEST_MARGIN_MS;
        let two = Envelope {
            max_known: 2,
            ..Envelope::unlimited(POLICY.max)
        };
        let mut a = table(2, 64);
        let mut b = limited(1, Envelope::unlimited(POLICY.max), &[(2, two)]);
        let claims: Vec<Claim> = [300, 400, 200, 500]
            .iter()
            .enumerate()
            .map(|(i, ttl)| {
                let target = format!("203.0.113.{}", 10 + i);
                signal(&mut a, "ids", &i.to_string(), &target, T0, Some(*ttl))
                    .unwrap()
                    .claim
            })
            .collect();
        for c in &claims {
            b.adopt(c.clone(), true, T0);
        }
        assert_eq!(b.refused_len(), 2);
        let same = |a: &BlockTable<FakeLists>, b: &BlockTable<FakeLists>, now: u64| {
            let (at_ms, digest) = a.settled_digest(now);
            digest_from(b.settled_ids_of(2, at_ms, now)) == digest
        };
        assert!(same(&a, &b, T0), "the refused claims count");
        let nearly = claims[2].expires_ms.unwrap() - DIGEST_MARGIN_MS;
        // This node's wall clock is set forward or back in between, as NTP does all day: the
        // refused claims are still compared by their signed ends (Codex on #197).
        for moved in [1, -1, 20_000, -20_000] {
            b.set_clock_offset(moved);
            b.tick(nearly - 1);
            assert!(same(&a, &b, nearly - 1), "the clock moved {moved} ms");
            b.tick(nearly);
            assert!(same(&a, &b, nearly), "the clock moved {moved} ms");
        }
        b.set_clock_offset(0);
        assert!(
            same(&a, &b, nearly),
            "a refused claim is left out by its end too"
        );
        let freed = claims[0].expires_ms.unwrap();
        a.tick(freed);
        b.tick(freed);
        assert!(
            !same(&a, &b, freed),
            "with room again the peer asks for what it refused"
        );
        b.adopt(claims[3].clone(), true, freed);
        assert!(same(&a, &b, freed));
    }

    /// A node whose share of a peer is full sees that peer as the peer sees itself: the claims
    /// it refused for want of room count in its view, so the peer's digest matches and no
    /// snapshot is asked for at every digest (RC-2 measurement 2026-11-07, finding 4). Once room
    /// frees the refused claims stop counting, the digests differ, and the snapshot then asked
    /// for fills the room.
    #[test]
    fn a_full_share_of_a_peer_matches_its_digest_until_room_frees() {
        let three = Envelope {
            max_known: 3,
            ..Envelope::unlimited(POLICY.max)
        };
        let mut a = table(2, 64);
        let mut b = limited(1, Envelope::unlimited(POLICY.max), &[(2, three)]);
        let claims: Vec<Claim> = (0..5)
            .map(|i| detect(&mut a, &format!("203.0.113.{}", 10 + i), T0))
            .collect();
        for c in &claims {
            b.adopt(c.clone(), true, T0);
        }
        assert_eq!(b.known_of(2), 3);
        assert_eq!(b.refused_len(), 2);
        assert_eq!(b.digest_of(2, T0), a.digest(T0), "a full share matches");
        // The issuer takes one held claim back: room for one, so the view differs.
        let first = claims[0].id();
        a.retract(2, std::slice::from_ref(&first), T0 + S);
        b.retract(2, std::slice::from_ref(&first), T0 + S);
        assert_eq!(b.known_of(2), 2);
        assert_ne!(b.digest_of(2, T0 + S), a.digest(T0 + S), "room: ask");
        // The snapshot fills it; the rest is refused again and the views match.
        for c in &claims[1..] {
            b.adopt(c.clone(), true, T0 + S);
        }
        assert_eq!(b.known_of(2), 3);
        assert_eq!(b.refused_len(), 1);
        assert_eq!(b.digest_of(2, T0 + S), a.digest(T0 + S));
    }

    /// A refused claim counts only for its own issuer and only while it lives; its issuer's
    /// retraction and its end make the table forget it.
    #[test]
    fn a_refused_claim_counts_for_its_issuer_until_it_ends_or_is_taken_back() {
        let none = Envelope {
            max_known: 0,
            ..Envelope::unlimited(POLICY.max)
        };
        let mut b = limited(1, none, &[]);
        let mut short = peer_claim(2, "203.0.113.30", T0);
        short.expires_ms = Some(T0 + 10 * S);
        let long = peer_claim(2, "203.0.113.31", T0);
        let other = peer_claim(3, "203.0.113.32", T0);
        for c in [&short, &long, &other] {
            assert_eq!(
                b.adopt(c.clone(), true, T0),
                Adoption::Refused(PEER_SHARE_FULL)
            );
        }
        assert_eq!(b.refused_len(), 3);
        let view = |t: &BlockTable<FakeLists>, issuer, now| {
            let mut ids = t.digest_ids_of(issuer, now);
            ids.sort();
            ids
        };
        let mut both = vec![short.id(), long.id()];
        both.sort();
        assert_eq!(view(&b, 2, T0), both);
        assert_eq!(view(&b, 3, T0), vec![other.id()]);
        assert_eq!(view(&b, 2, T0 + 10 * S), vec![long.id()], "ended");
        b.tick(T0 + 9 * S);
        assert_eq!(b.refused_len(), 3, "a tick before its end keeps it");
        // Its end is a wall-clock time: with that clock five seconds back it has not come.
        b.set_clock_offset(-(5 * S as i64));
        assert_eq!(view(&b, 2, T0 + 14 * S), both);
        b.tick(T0 + 14 * S);
        assert_eq!(b.refused_len(), 3);
        assert_eq!(view(&b, 2, T0 + 15 * S), vec![long.id()], "ended");
        b.set_clock_offset(0);
        b.tick(T0 + 10 * S);
        assert_eq!(b.refused_len(), 2);
        // Another node's retraction of it does not take it back; its issuer's does.
        b.retract(3, std::slice::from_ref(&long.id()), T0 + 11 * S);
        assert_eq!(b.refused_len(), 2);
        b.retract(2, std::slice::from_ref(&long.id()), T0 + 11 * S);
        assert_eq!(b.refused_len(), 1);
        assert!(view(&b, 2, T0 + 11 * S).is_empty());
    }

    /// At MAX_REFUSED_CLAIMS a new refusal is not remembered; one already remembered still
    /// takes its newer end.
    #[test]
    fn refused_claims_are_remembered_up_to_their_bound() {
        // RUNBOOK §4 plans for this many: every claim peers together may hold here.
        assert_eq!(MAX_REFUSED_CLAIMS, 196_608);
        let mut t = table(1, 64);
        for i in 0..MAX_REFUSED_CLAIMS {
            t.note_refused(format!("r{i}"), 2, Some(T0));
        }
        t.note_refused("past".into(), 2, Some(T0));
        assert_eq!(t.refused_len(), MAX_REFUSED_CLAIMS);
        assert!(!t.refused[&2].contains_key("past"));
        assert_eq!(t.refused_count, MAX_REFUSED_CLAIMS);
        t.note_refused("r0".into(), 2, Some(T0 + S));
        assert_eq!(t.refused[&2].get("r0"), Some(&Some(T0 + S)));
        assert_eq!(t.refused_count, MAX_REFUSED_CLAIMS);
    }

    /// A retraction finds its block through the target's reasons, not through the event
    /// memory: after MAX_EVENTS later events evicted the signal's id, the retraction still
    /// lifts the block it justified (review 2026-11-30 said otherwise).
    #[test]
    fn a_retraction_lifts_its_block_after_the_event_memory_forgot_the_signal() {
        let mut t = table(1, 64);
        signal(&mut t, "crowdsec", "17", "203.0.113.9", T0, None).unwrap();
        for i in 0..MAX_EVENTS {
            t.record_event("flood", &i.to_string(), T0 + S);
        }
        assert!(!t.event_seen("crowdsec", "17", T0 + S), "evicted");
        let out = t.retract_detection("crowdsec", "17", ip("203.0.113.9"), T0 + 2 * S);
        assert!(lifted(&out), "{out:?}");
        assert!(!t.is_blocked(ip("203.0.113.9")));
    }

    /// With every reason slot taken, a new target is not remembered and a new reason of a
    /// remembered target holds anonymously without growing the count; a slot freed by a
    /// retraction takes the next reason as retractable again.
    #[test]
    fn reasons_are_bounded_in_all_and_a_full_table_keeps_new_ones_anonymous() {
        let mut t = table(1, 64);
        let targets = MAX_SUPPORT_REASONS / MAX_SUPPORT_PER_TARGET;
        for i in 0..targets {
            for e in 0..MAX_SUPPORT_PER_TARGET {
                t.note_support(
                    net_of(i),
                    Some(event_key("ids", &format!("{i}-{e}"))),
                    Some(T0 + S),
                );
            }
        }
        assert_eq!(t.support_reasons, MAX_SUPPORT_REASONS);
        t.note_support(net_of(targets), Some(event_key("ids", "new")), Some(T0 + S));
        assert!(
            !t.support.contains_key(&net_of(targets)),
            "a new target finds no room"
        );
        t.note_support(net_of(0), Some(event_key("ids", "more")), Some(T0 + 9 * S));
        assert_eq!(t.support_reasons, MAX_SUPPORT_REASONS);
        let list = &t.support[&net_of(0)];
        assert_eq!(list.iter().filter(|s| s.event.is_none()).count(), 1);
        assert!(list
            .iter()
            .any(|s| s.event.is_none() && s.until == Some(T0 + 9 * S)));
        // A second new reason joins the same anonymous slot.
        t.note_support(
            net_of(0),
            Some(event_key("ids", "again")),
            Some(T0 + 10 * S),
        );
        assert_eq!(t.support_reasons, MAX_SUPPORT_REASONS);
        t.support.get_mut(&net_of(1)).unwrap().pop();
        t.support_reasons -= 1;
        t.note_support(net_of(1), Some(event_key("ids", "back")), Some(T0 + S));
        assert!(t.support[&net_of(1)]
            .iter()
            .any(|s| s.event == Some(event_key("ids", "back"))));
        t.tick(T0 + 2 * S);
        assert_eq!(
            t.support_reasons, 1,
            "only the anonymous reason of net 0 lives"
        );
    }

    /// Every own detector claim the table can hold carries its reasons, so a retraction of
    /// the newest one lifts it with every reasons slot of a blocklist's worth taken (before,
    /// the 65 537th target had none and the retraction answered that nothing was held).
    #[test]
    fn an_own_detector_claim_past_a_blocklist_of_targets_can_still_be_retracted() {
        let mut t = table(1, 64);
        for i in 0..common::BLOCKLIST_CAPACITY as usize {
            t.note_support(net_of(i), None, Some(T0 + 600 * S));
        }
        signal(&mut t, "crowdsec", "17", "203.0.113.9", T0, None).unwrap();
        let out = t.retract_detection("crowdsec", "17", ip("203.0.113.9"), T0 + S);
        assert!(lifted(&out), "{out:?}");
    }

    /// A target that turns protected is suspended whether or not its kernel entry could be
    /// removed now: the node records the correction either way (finding 38a8356ac659 on #86).
    #[test]
    fn a_protected_target_is_suspended_also_when_its_deletion_is_pending() {
        let mut t = table(1, 64);
        let a = ip("203.0.113.1");
        let b = ip("203.0.113.2");
        detect(&mut t, "203.0.113.1", T0);
        detect(&mut t, "203.0.113.2", T0);
        t.lists.fail_delete = true;
        let (unblocked, suspended) = t.recheck_suspending(|net| net != a && net != b, T0 + S);
        assert!(unblocked.is_empty());
        assert_eq!(suspended, vec![a, b]);
        t.lists.fail_delete = false;
        // Allowed again: nothing is suspended.
        let (_, suspended) = t.recheck_suspending(|_| true, T0 + 2 * S);
        assert!(suspended.is_empty());
        let (unblocked, suspended) = t.recheck_suspending(|net| net != b, T0 + 3 * S);
        assert_eq!((unblocked, suspended), (vec![b], vec![b]));
    }

    #[test]
    fn mass_expiry_spreads_kernel_deletes_across_ticks_within_budget() {
        let mut t = table(1, MAX_TICK_SETTLES * 3);
        let total = MAX_TICK_SETTLES * 2 + 17;
        for i in 0..total {
            let a = (i / 65_536) % 250 + 1;
            let b = (i / 256) % 256;
            let c = i % 256;
            let cidr = format!("10.{a}.{b}.{c}");
            detect(&mut t, &cidr, T0);
        }
        assert_eq!(t.active(), total);
        assert_eq!(t.settle_backlog(), 0);

        let end = T0 + ms(POLICY.base) + 1;
        let first = t.tick(end);
        assert_eq!(first.len(), MAX_TICK_SETTLES);
        assert_eq!(t.lists.deletes, MAX_TICK_SETTLES);
        assert_eq!(t.settle_backlog(), total - MAX_TICK_SETTLES);
        assert_eq!(t.active(), total - MAX_TICK_SETTLES);
        assert!(
            t.still_blocks(ip("10.1.32.16"), end),
            "deferred target stays marked still_blocks until reconciled"
        );

        let second = t.tick(end + 100);
        assert_eq!(second.len(), MAX_TICK_SETTLES);
        assert_eq!(t.lists.deletes, MAX_TICK_SETTLES * 2);
        assert_eq!(t.settle_backlog(), 17);

        let third = t.tick(end + 200);
        assert_eq!(third.len(), 17);
        assert_eq!(t.lists.deletes, total);
        assert_eq!(t.settle_backlog(), 0);
        assert_eq!(t.active(), 0);
    }

    #[test]
    fn urgent_operator_lift_bypasses_mass_expiry_backlog() {
        let mut t = table(1, MAX_TICK_SETTLES * 2);
        let total = MAX_TICK_SETTLES + 5;
        for i in 0..total {
            let b = i / 256;
            let c = i % 256;
            detect(&mut t, &format!("192.0.{b}.{c}"), T0);
        }
        // Keep the last expired target (`192.0.16.4`, deferred into backlog) enforced by an
        // operator claim as well, so lift() hits an actively queued backlog target directly.
        let deferred_and_urgent = ip("192.0.16.4");
        t.add_local(
            deferred_and_urgent,
            ClaimKind::Operator,
            "urgent-ban",
            T0 + 1,
        )
        .unwrap();
        let end = T0 + ms(POLICY.base) + 1;
        let first = t.tick(end);
        assert_eq!(first.len(), MAX_TICK_SETTLES);
        assert_eq!(t.settle_backlog(), 5);
        assert!(t.is_blocked(deferred_and_urgent));

        // Urgent lift reconciles immediately and clears the target from the expiry backlog.
        let lifted = t.lift(deferred_and_urgent, end + 10).unwrap();
        assert_eq!(lifted.claims, 1);
        assert!(!t.is_blocked(deferred_and_urgent));
        assert_eq!(t.settle_backlog(), 4);

        let second = t.tick(end + 20);
        assert_eq!(second.len(), 4);
        assert_eq!(t.settle_backlog(), 0);
    }

    #[test]
    fn bounds_gauges_partition_retractions_and_count_leases() {
        let mut t = table(1, 64);
        assert_eq!(t.retraction_records_by_scope(), (0, 0));
        assert_eq!(t.lease_records(), 0);
        // Operator lift of own detector claim counts under "own" and adds no lease record.
        t.add_local(ip("203.0.113.10"), ClaimKind::Detector, "own", T0)
            .unwrap();
        assert!(t.lift(ip("203.0.113.10"), T0 + S).is_ok());
        assert_eq!(t.retraction_records_by_scope(), (1, 0));
        assert_eq!(t.lease_records(), 0);
        // Detector retraction also counts under "own".
        signal(&mut t, "crowdsec", "18", "203.0.113.11", T0 + S, None).unwrap();
        assert!(lifted(&t.retract_detection(
            "crowdsec",
            "18",
            ip("203.0.113.11"),
            T0 + 2 * S,
        )));
        assert_eq!(t.retraction_records_by_scope(), (2, 0));
        // Peer claim records a lease entry; peer retraction counts under "peer".
        let pc = peer_claim(2, "203.0.113.20", T0);
        assert_eq!(t.adopt(pc.clone(), true, T0 + 2 * S), Adoption::Enforced);
        assert_eq!(t.lease_records(), 1);
        t.retract(2, &[pc.id()], T0 + 3 * S);
        assert_eq!(t.retraction_records_by_scope(), (2, 1));
    }
}

/// Per-source enforcement (ADR-0035): an observing source's blocks observe in the kernel and act
/// nowhere else, a dropping source's act, and the two kept apart across merges and restarts.
#[cfg(test)]
mod source_mode_tests {
    use super::*;

    const SM_POLICY: TtlPolicy = TtlPolicy {
        base: Duration::from_secs(60),
        max: Duration::from_secs(600),
    };
    const SM_T0: u64 = 1_000_000_000;
    const SM_S: u64 = 1000;
    const SM_NODE: u64 = 1;

    /// A kernel map stand-in that remembers whether each entry observes.
    #[derive(Default)]
    struct SmModeLists {
        sm_entries: HashMap<IpNet, bool>,
        hits: HashMap<IpNet, u64>,
        /// Entries rewritten in place.
        rewrites: usize,
    }

    impl Blocklist for SmModeLists {
        fn add(&mut self, sm_net: IpNet) -> Result<(), MapError> {
            self.add_observing(sm_net, false)
        }
        fn add_observing(&mut self, sm_net: IpNet, observe: bool) -> Result<(), MapError> {
            self.sm_entries.insert(sm_net, observe);
            Ok(())
        }
        fn set_observing(&mut self, sm_net: IpNet, observe: bool) -> Result<(), MapError> {
            match self.sm_entries.get_mut(&sm_net) {
                Some(o) => {
                    *o = observe;
                    self.rewrites += 1;
                    Ok(())
                }
                None => Err(MapError::KeyNotFound),
            }
        }
        fn delete(&mut self, sm_net: IpNet) -> Result<(), MapError> {
            self.sm_entries
                .remove(&sm_net)
                .map(|_| ())
                .ok_or(MapError::KeyNotFound)
        }
        fn hits(&self, sm_net: IpNet) -> Option<u64> {
            self.sm_entries
                .contains_key(&sm_net)
                .then(|| self.hits.get(&sm_net).copied().unwrap_or(0))
        }
    }

    fn sm_net(s: &str) -> IpNet {
        parse_target(s).unwrap()
    }

    /// A table whose `ids` source observes and every other source drops.
    fn sm_moded() -> BlockTable<SmModeLists> {
        let mut t = BlockTable::with_lists(SmModeLists::default(), SM_POLICY, SM_NODE);
        t.set_source_modes(&[("ids".into(), SourceMode::Observe)], SourceMode::Drop)
            .unwrap();
        t
    }

    fn sm_signal(
        t: &mut BlockTable<SmModeLists>,
        source: &str,
        id: Option<&str>,
        target: &str,
        now: u64,
        ttl_secs: u64,
    ) -> Detected {
        t.detect_from(
            sm_net(target),
            "test",
            now,
            Some(source),
            id.map(|id| (source, id)),
            Some(Duration::from_secs(ttl_secs)),
        )
    }

    fn sm_observing(t: &BlockTable<SmModeLists>, target: &str) -> Option<bool> {
        t.lists.sm_entries.get(&sm_net(target)).copied()
    }

    #[test]
    fn a_target_only_an_observing_source_holds_observes_in_the_kernel() {
        let mut t = sm_moded();
        assert!(matches!(
            sm_signal(&mut t, "ids", Some("1"), "203.0.113.7", SM_T0, 300),
            Detected::Added(_)
        ));
        assert_eq!(sm_observing(&t, "203.0.113.7"), Some(true));
        assert!(t.observes_target(sm_net("203.0.113.7"), SM_T0));
        assert!(
            t.acting_ips().is_empty(),
            "FlowSpec announces no sm_observing entry"
        );
        sm_signal(&mut t, "crowdsec", Some("2"), "203.0.113.8", SM_T0, 300);
        assert_eq!(sm_observing(&t, "203.0.113.8"), Some(false));
        assert_eq!(t.acting_ips(), HashSet::from([sm_net("203.0.113.8")]));
    }

    #[test]
    fn a_dropping_source_joining_makes_the_entry_drop_and_its_end_observe_again() {
        let mut t = sm_moded();
        sm_signal(&mut t, "ids", Some("1"), "203.0.113.7", SM_T0, 600);
        sm_signal(
            &mut t,
            "crowdsec",
            Some("2"),
            "203.0.113.7",
            SM_T0 + SM_S,
            60,
        );
        assert_eq!(sm_observing(&t, "203.0.113.7"), Some(false));
        t.tick(SM_T0 + 62 * SM_S);
        assert_eq!(
            sm_observing(&t, "203.0.113.7"),
            Some(true),
            "the dropping reason ended; only the sm_observing one holds"
        );
        // A retraction of the dropping source's event has the same effect.
        sm_signal(
            &mut t,
            "crowdsec",
            Some("3"),
            "203.0.113.7",
            SM_T0 + 63 * SM_S,
            60,
        );
        assert_eq!(sm_observing(&t, "203.0.113.7"), Some(false));
        t.retract_detection("crowdsec", "3", sm_net("203.0.113.7"), SM_T0 + 64 * SM_S);
        assert_eq!(sm_observing(&t, "203.0.113.7"), Some(true));
    }

    /// A reason that ran out lends its source to none that comes after it, ticked or not
    /// (ADR-0035): what a dropping source held a second ago does not make an observing source
    /// drop now, and leaves the count of reasons as the tick would.
    #[test]
    fn a_dropping_reason_that_ran_out_does_not_make_the_next_one_drop() {
        // With a longer observed block running, the signals are merged into it; without, each
        // makes one.
        for (ticked, running) in [(false, false), (true, false), (false, true), (true, true)] {
            let mut t = sm_moded();
            if running {
                sm_signal(&mut t, "ids", Some("1"), "203.0.113.7", SM_T0, 600);
            }
            sm_signal(&mut t, "crowdsec", None, "203.0.113.7", SM_T0, 1);
            assert_eq!(sm_observing(&t, "203.0.113.7"), Some(false));
            if ticked {
                t.tick(SM_T0 + SM_S);
            }
            sm_signal(&mut t, "ids", None, "203.0.113.7", SM_T0 + SM_S, 60);
            assert_eq!(
                sm_observing(&t, "203.0.113.7"),
                Some(true),
                "ticked {ticked}, running {running}"
            );
            assert_eq!(t.support_reasons, 1 + usize::from(running));
        }
    }

    /// When the node ticks decides nothing but when an ended block leaves the kernel: of two
    /// nodes with one history, one ticking before every step and one only now and then, each
    /// answers every event, retraction, ban and lift alike, and after a tick of both they hold,
    /// observe, offer and would save the same.
    mod ticks {
        use super::*;
        use proptest::prelude::*;

        const TARGETS: &[&str] = &[
            "203.0.113.1",
            "203.0.113.2",
            "203.0.113.0/24",
            "2001:db8::1",
        ];
        const SOURCES: &[&str] = &["ids", "crowdsec", "waf"];

        #[derive(Clone, Debug)]
        enum Op {
            Signal(usize, Option<u8>, usize, Option<u64>),
            Retract(usize, u8, usize),
            Ban(usize),
            Lift(usize),
            FlushDetector,
            FlushAll,
            /// Peer 2 sends an earlier claim again.
            PeerAgain(usize),
            /// A claim of peer 2 arrives with this many seconds left: fewer than a lease has, which
            /// starts when a waiting claim is admitted, so at a tick.
            Peer(usize, u64),
            /// A peer takes back every claim of peer 2 on the target: peer 2, or one that may not.
            PeerRetract(u64, usize),
            Protect(usize),
            Switch(usize, bool),
            Pass(u64),
            Tick,
        }

        fn op() -> BoxedStrategy<Op> {
            let t = || 0..TARGETS.len();
            let s = || 0..SOURCES.len();
            let ttl = || prop_oneof![2 => (1..4u64).prop_map(Some), 2 => (1..900u64).prop_map(Some), 1 => Just(None)];
            prop_oneof![
                8 => (s(), prop::option::weighted(0.8, 0..12u8), t(), ttl())
                    .prop_map(|(s, e, t, ttl)| Op::Signal(s, e, t, ttl)),
                3 => (s(), 0..12u8, t()).prop_map(|(s, e, t)| Op::Retract(s, e, t)),
                1 => t().prop_map(Op::Ban),
                1 => t().prop_map(Op::Lift),
                1 => Just(Op::FlushDetector),
                3 => (t(), prop_oneof![1..4u64, 1..500u64]).prop_map(|(t, ttl)| Op::Peer(t, ttl)),
                1 => Just(Op::FlushAll),
                2 => (0..40usize).prop_map(Op::PeerAgain),
                2 => (prop_oneof![3 => Just(2u64), 1 => Just(3)], t()).prop_map(|(by, t)| Op::PeerRetract(by, t)),
                1 => t().prop_map(Op::Protect),
                1 => (s(), any::<bool>()).prop_map(|(s, drop)| Op::Switch(s, drop)),
                5 => prop_oneof![6 => 0..3_000u64, 2 => 0..400_000u64, 1 => 0..50 * 3_600_000u64].prop_map(Op::Pass),
                1 => Just(Op::Tick),
            ]
            .boxed()
        }

        /// One node and what its host protects.
        struct Node {
            t: BlockTable<SmModeLists>,
            never: HashSet<IpNet>,
        }

        impl Node {
            fn new() -> Self {
                Node {
                    t: sm_moded(),
                    never: HashSet::new(),
                }
            }

            fn step(&mut self, op: &Op, now: u64, peers: &[(usize, Claim)]) -> String {
                let t = &mut self.t;
                match op {
                    // The node refuses these before the table is asked.
                    Op::Signal(_, _, i, _) | Op::Ban(i)
                        if self.never.contains(&sm_net(TARGETS[*i])) =>
                    {
                        "protected".into()
                    }
                    Op::Signal(s, event, i, ttl) => {
                        let id = event.map(|e| e.to_string());
                        let event = id.as_deref().map(|id| (SOURCES[*s], id));
                        let ttl = ttl.map(Duration::from_secs);
                        let net = sm_net(TARGETS[*i]);
                        match t.detect_from(net, "test", now, Some(SOURCES[*s]), event, ttl) {
                            Detected::Duplicate => "duplicate".into(),
                            Detected::Added(a) => {
                                format!("added {:?} new {}", a.ttl, a.new)
                            }
                            Detected::Refused(why) => why.to_string(),
                        }
                    }
                    Op::Retract(s, event, i) => {
                        let net = sm_net(TARGETS[*i]);
                        let r = t.retract_detection(SOURCES[*s], &event.to_string(), net, now);
                        r.label().into()
                    }
                    Op::Ban(i) => t
                        .add_local(sm_net(TARGETS[*i]), ClaimKind::Operator, "op", now)
                        .map_or_else(|why| format!("{why:?}"), |a| a.claim.id()),
                    Op::Lift(i) => match t.lift(sm_net(TARGETS[*i]), now) {
                        Ok(l) => format!("{} lifted, {} for the mesh", l.claims, l.retracted.len()),
                        Err(why) => format!("{why:?}"),
                    },
                    Op::FlushDetector | Op::FlushAll => {
                        let (released, l) = if matches!(op, Op::FlushAll) {
                            t.flush_all(now)
                        } else {
                            t.flush_detector(now)
                        };
                        format!(
                            "released {released:?}, {} lifted, {} for the mesh",
                            l.claims,
                            l.retracted.len()
                        )
                    }
                    Op::Peer(..) | Op::PeerAgain(_) => {
                        let sent = match op {
                            Op::PeerAgain(n) => peers.get(n % peers.len().max(1)),
                            _ => peers.last(),
                        };
                        let Some((_, claim)) = sent else {
                            return String::new();
                        };
                        let allowed = !self.never.contains(&claim.net().unwrap());
                        format!("{:?}", t.adopt(claim.clone(), allowed, now))
                    }
                    Op::PeerRetract(by, i) => {
                        let of = peers.iter().filter(|(t, _)| t == i);
                        let ids: Vec<ClaimId> = of.map(|(_, c)| c.id()).collect();
                        format!("unblocked {:?}", t.retract(*by, &ids, now))
                    }
                    Op::Protect(i) => {
                        let net = sm_net(TARGETS[*i]);
                        if !self.never.remove(&net) {
                            self.never.insert(net);
                        }
                        let never = self.never.clone();
                        format!("{:?}", t.recheck_suspending(|n| !never.contains(&n), now))
                    }
                    Op::Switch(s, drop) => {
                        let mode = if *drop {
                            SourceMode::Drop
                        } else {
                            SourceMode::Observe
                        };
                        format!(
                            "{:?}",
                            t.switch_source_modes(&[(SOURCES[*s].into(), mode)], now)
                        )
                    }
                    Op::Pass(_) | Op::Tick => String::new(),
                }
            }

            /// Everything a tick may leave different, after one.
            fn state(&mut self, now: u64, peers: &[(usize, Claim)]) -> Vec<String> {
                self.t.tick(now);
                let mut entries: Vec<String> = self
                    .t
                    .lists
                    .sm_entries
                    .iter()
                    .map(|e| format!("{e:?}"))
                    .collect();
                entries.sort();
                let offers: Vec<_> = TARGETS
                    .iter()
                    .map(|n| {
                        // Without an own claim there is nothing to withhold: the mark a peer's
                        // claim keeps alive is set again by the next own one.
                        let own = !self.t.own_standing(sm_net(n), now).is_empty();
                        let withholds = own && self.t.withholds(sm_net(n));
                        (self.t.offers_own(sm_net(n), now), withholds)
                    })
                    .collect();
                let mut ids = self.t.digest_ids_of(2, now);
                ids.sort();
                let mut saved = self.t.take_persisted(now);
                // What was taken back after its own end takes nothing back, however long its
                // record is kept.
                let live = |id: &ClaimId| {
                    let mut of = peers.iter().map(|(_, c)| c);
                    of.any(|c| c.live_at(now) && c.id() == *id)
                };
                saved.operator_lifts.retain(|(id, _)| live(id));
                saved.retracted.retain(|(id, _)| live(id));
                saved.peer_ends.clear();
                // Compared above.
                saved.withheld.clear();
                // An own claim is issued again when its last dropping reason ends, which only a
                // tick sees: its id differs, not what it holds nor until when.
                let mut own: Vec<_> = std::mem::take(&mut saved.claims)
                    .into_iter()
                    .map(|c| (c.target, format!("{:?}", c.kind), c.expires_ms))
                    .collect();
                own.sort();
                vec![
                    format!("entries {entries:?}"),
                    format!("offers {offers:?}"),
                    format!("own {own:?}"),
                    format!("peer {ids:?}"),
                    format!("reasons {}", self.t.support_reasons),
                    format!("saved {saved:?}"),
                ]
            }
        }

        /// What `op` brings before the node acts: time, or a claim of peer 2.
        fn arrive(op: &Op, now: &mut u64, peers: &mut Vec<(usize, Claim)>) {
            match op {
                Op::Pass(ms) => *now += ms,
                Op::Peer(i, ttl) => peers.push((
                    *i,
                    Claim {
                        issuer: 2,
                        kind: ClaimKind::Detector,
                        target: TARGETS[*i].into(),
                        issued_ms: *now,
                        expires_ms: Some(*now + ttl * SM_S),
                        reason: "peer".into(),
                    },
                )),
                _ => {}
            }
        }

        proptest! {
            #![proptest_config(ProptestConfig {
                cases: std::env::var("SOKOL_FUZZ_CASES").ok().and_then(|v| v.parse().ok()).unwrap_or(2048),
                max_shrink_iters: 20_000,
                ..ProptestConfig::default()
            })]
            /// Whatever changes what the state file would hold marks the table changed: the node
            /// writes the file for nothing else, so a restart loses a change left unmarked.
            #[test]
            fn no_change_to_what_is_saved_is_left_unmarked(ops in prop::collection::vec(op(), 1..40)) {
                let mut node = Node::new();
                let mut peers: Vec<(usize, Claim)> = Vec::new();
                let mut now = SM_T0;
                for (n, op) in ops.iter().enumerate() {
                    // Written before the time passes: what runs out meanwhile is still in the file.
                    let mut before = node.t.take_persisted(now);
                    arrive(op, &mut now, &mut peers);
                    if matches!(op, Op::Pass(_) | Op::Tick) {
                        node.t.tick(now);
                    }
                    node.step(op, now, &peers);
                    if !node.t.dirty() {
                        let after = node.t.take_persisted(now);
                        before.saved_ms = after.saved_ms;
                        prop_assert_eq!(before, after, "step {} {:?}", n, op);
                    }
                }
            }

            #[test]
            fn when_the_node_ticks_changes_no_answer(ops in prop::collection::vec(op(), 1..40)) {
                let (mut often, mut rarely) = (Node::new(), Node::new());
                let mut peers: Vec<(usize, Claim)> = Vec::new();
                let mut now = SM_T0;
                for (n, op) in ops.iter().enumerate() {
                    arrive(op, &mut now, &mut peers);
                    often.t.tick(now);
                    let (a, b) = (often.step(op, now, &peers), rarely.step(op, now, &peers));
                    prop_assert_eq!(a, b, "step {} {:?}: ticked, not", n, op);
                    if matches!(op, Op::Tick) || n + 1 == ops.len() {
                        for (a, b) in often.state(now, &peers).into_iter().zip(rarely.state(now, &peers)) {
                            prop_assert_eq!(a, b, "after step {} {:?}: ticked, not", n, op);
                        }
                    }
                }
            }
        }
    }

    #[test]
    fn an_operator_ban_on_an_observed_target_drops() {
        let mut t = sm_moded();
        sm_signal(&mut t, "ids", Some("1"), "203.0.113.7", SM_T0, 600);
        t.add_local(
            sm_net("203.0.113.7"),
            ClaimKind::Operator,
            "ban",
            SM_T0 + SM_S,
        )
        .unwrap();
        assert_eq!(sm_observing(&t, "203.0.113.7"), Some(false));
    }

    #[test]
    fn an_own_claim_only_observing_sources_hold_is_not_offered_to_the_mesh() {
        let mut t = sm_moded();
        let empty = t.digest(SM_T0);
        sm_signal(&mut t, "ids", Some("1"), "203.0.113.7", SM_T0, 600);
        assert!(t.snapshot(SM_T0 + SM_S).0.is_empty());
        assert_eq!(t.digest(SM_T0 + SM_S), empty);
        sm_signal(
            &mut t,
            "crowdsec",
            Some("2"),
            "203.0.113.7",
            SM_T0 + 2 * SM_S,
            600,
        );
        assert_eq!(
            t.snapshot(SM_T0 + 3 * SM_S).0.len(),
            1,
            "a dropping source joined"
        );
        assert_ne!(t.digest(SM_T0 + 3 * SM_S), empty);
    }

    #[test]
    fn an_observing_sources_signal_that_finds_no_room_is_refused() {
        let mut t = sm_moded();
        t.support_reasons = MAX_SUPPORT_REASONS;
        let out = sm_signal(&mut t, "ids", Some("1"), "203.0.113.7", SM_T0, 600);
        assert!(matches!(out, Detected::Refused(why) if why == NO_ROOM_FOR_OBSERVE));
        assert!(t.lists.sm_entries.is_empty());
        // A dropping source's block still stands without its reason, as before ADR-0035.
        let out = sm_signal(&mut t, "crowdsec", Some("2"), "203.0.113.7", SM_T0, 600);
        assert!(matches!(out, Detected::Added(_)));
        assert_eq!(sm_observing(&t, "203.0.113.7"), Some(false));
    }

    #[test]
    fn a_shared_slot_keeps_the_dropping_source() {
        let mut t = sm_moded();
        // Reasons without an event id share the target's anonymous slot.
        sm_signal(&mut t, "ids", None, "203.0.113.7", SM_T0, 600);
        assert_eq!(sm_observing(&t, "203.0.113.7"), Some(true));
        sm_signal(&mut t, "crowdsec", None, "203.0.113.7", SM_T0 + SM_S, 600);
        assert_eq!(sm_observing(&t, "203.0.113.7"), Some(false));
        sm_signal(&mut t, "ids", None, "203.0.113.7", SM_T0 + 2 * SM_S, 600);
        assert_eq!(
            sm_observing(&t, "203.0.113.7"),
            Some(false),
            "an sm_observing reason merged into the slot does not make it observe"
        );
    }

    #[test]
    fn reason_sources_survive_a_restart_and_unsourced_reasons_take_the_default() {
        let mut t = sm_moded();
        sm_signal(&mut t, "ids", Some("1"), "203.0.113.7", SM_T0, 600);
        sm_signal(&mut t, "crowdsec", Some("2"), "203.0.113.8", SM_T0, 600);
        let saved = t.take_persisted(SM_T0 + SM_S);
        let mut back = sm_moded();
        back.restore(
            sm_parse_state(&serde_json::to_vec(&saved).unwrap()),
            |_| true,
            SM_T0 + 2 * SM_S,
        );
        assert_eq!(sm_observing(&back, "203.0.113.7"), Some(true));
        assert_eq!(sm_observing(&back, "203.0.113.8"), Some(false));
        // A file written before sources were kept: every reason is the default source's.
        let mut old = saved;
        old.sources.clear();
        old.support_sources.clear();
        let mut back = BlockTable::with_lists(SmModeLists::default(), SM_POLICY, SM_NODE);
        back.set_source_modes(&[("ids".into(), SourceMode::Drop)], SourceMode::Observe)
            .unwrap();
        back.restore(old, |_| true, SM_T0 + 2 * SM_S);
        assert_eq!(sm_observing(&back, "203.0.113.7"), Some(true));
        assert_eq!(sm_observing(&back, "203.0.113.8"), Some(true));
    }

    fn sm_parse_state(bytes: &[u8]) -> Persisted {
        crate::state_input::parse(bytes).unwrap()
    }

    #[test]
    fn source_names_are_bounded_and_later_ones_take_the_default_mode() {
        let mut t = BlockTable::with_lists(SmModeLists::default(), SM_POLICY, SM_NODE);
        t.set_source_modes(&[], SourceMode::Observe).unwrap();
        for i in 0..MAX_SOURCE_NAMES {
            assert_eq!(usize::from(t.source_index(&format!("s{i}"))), i);
        }
        assert_eq!(t.source_index("one-too-many"), DEFAULT_SOURCE);
        let named: Vec<(String, SourceMode)> = (0..=MAX_SOURCE_NAMES)
            .map(|i| (format!("n{i}"), SourceMode::Drop))
            .collect();
        assert!(t.set_source_modes(&named, SourceMode::Drop).is_err());
        assert!(t
            .set_source_modes(
                &[
                    ("a".into(), SourceMode::Drop),
                    ("a".into(), SourceMode::Observe)
                ],
                SourceMode::Drop
            )
            .is_err());
    }

    #[test]
    fn an_outcome_says_whether_its_entry_observed_dropped_or_both() {
        let mut t = sm_moded();
        sm_signal(&mut t, "ids", Some("1"), "203.0.113.7", SM_T0, 60);
        sm_signal(&mut t, "crowdsec", Some("2"), "203.0.113.8", SM_T0, 60);
        sm_signal(&mut t, "ids", Some("3"), "203.0.113.9", SM_T0, 60);
        sm_signal(&mut t, "crowdsec", Some("4"), "203.0.113.9", SM_T0, 30);
        t.tick(SM_T0 + 31 * SM_S);
        t.tick(SM_T0 + 61 * SM_S);
        let (outcomes, _) = t.take_outcomes();
        let mut got: Vec<(String, &str)> = outcomes
            .iter()
            .map(|o| (show(&o.net), o.modes.label()))
            .collect();
        got.sort();
        assert_eq!(
            got,
            vec![
                ("203.0.113.7".to_string(), "observe"),
                ("203.0.113.8".to_string(), "drop"),
                ("203.0.113.9".to_string(), "mixed"),
            ]
        );
    }

    fn sm_names(t: &BlockTable<SmModeLists>) -> Vec<&str> {
        t.sources.iter().map(|(n, _)| n.as_str()).collect()
    }

    fn sm_reasons(t: &BlockTable<SmModeLists>, target: &str) -> Vec<(bool, u8)> {
        t.support
            .get(&sm_net(target))
            .map(|l| l.iter().map(|s| (s.event.is_some(), s.source)).collect())
            .unwrap_or_default()
    }

    #[test]
    fn setting_modes_keeps_the_sources_seen_and_their_reasons() {
        let full: Vec<(String, SourceMode)> = (0..MAX_SOURCE_NAMES)
            .map(|i| (format!("n{i}"), SourceMode::Drop))
            .collect();
        let mut t = BlockTable::with_lists(SmModeLists::default(), SM_POLICY, SM_NODE);
        assert!(
            t.set_source_modes(&full, SourceMode::Drop).is_ok(),
            "exactly the bound"
        );
        // A source seen in a signal, in the default mode (observe), then the modes set again.
        let mut t = BlockTable::with_lists(SmModeLists::default(), SM_POLICY, SM_NODE);
        t.set_source_modes(&[], SourceMode::Observe).unwrap();
        sm_signal(&mut t, "x", Some("1"), "203.0.113.7", SM_T0, 600);
        t.set_source_modes(&[("ids".into(), SourceMode::Drop)], SourceMode::Observe)
            .unwrap();
        assert_eq!(sm_names(&t), ["ids", "x"]);
        assert!(
            t.observes_target(sm_net("203.0.113.7"), SM_T0 + SM_S),
            "x's reason kept x's mode"
        );
        // Named now: no second entry, and its sm_reasons take the new mode.
        t.set_source_modes(&[("x".into(), SourceMode::Drop)], SourceMode::Observe)
            .unwrap();
        assert_eq!(sm_names(&t), ["x", "ids"]);
        assert!(!t.observes_target(sm_net("203.0.113.7"), SM_T0 + SM_S));
        // No room left: x is no longer told apart; its reason is the default source's.
        t.set_source_modes(&full, SourceMode::Observe).unwrap();
        assert_eq!(t.sources.len(), MAX_SOURCE_NAMES);
        assert!(!sm_names(&t).contains(&"x"));
        assert_eq!(sm_reasons(&t, "203.0.113.7"), vec![(true, DEFAULT_SOURCE)]);
        assert!(t.observes_target(sm_net("203.0.113.7"), SM_T0 + SM_S));
    }

    #[test]
    fn a_reason_ending_now_no_longer_holds_or_is_saved() {
        let mut t = sm_moded();
        sm_signal(&mut t, "ids", Some("1"), "203.0.113.7", SM_T0, 600);
        sm_signal(&mut t, "crowdsec", Some("2"), "203.0.113.7", SM_T0, 60);
        let end = SM_T0 + 60 * SM_S;
        assert!(!t.observes_target(sm_net("203.0.113.7"), end - 1));
        assert!(t.observes_target(sm_net("203.0.113.7"), end));
        let saved = t.take_persisted(end);
        assert_eq!(saved.support.len(), 1);
        assert_eq!(saved.support[0].1.len(), 1, "the ended reason is not saved");
        assert_eq!(saved.support_sources, vec![("203.0.113.7".into(), vec![0])]);
    }

    #[test]
    fn an_unchanged_mode_is_not_rewritten() {
        let mut t = sm_moded();
        sm_signal(&mut t, "ids", Some("1"), "203.0.113.7", SM_T0, 600);
        sm_signal(&mut t, "ids", Some("2"), "203.0.113.7", SM_T0 + SM_S, 600);
        sm_signal(&mut t, "crowdsec", Some("3"), "203.0.113.8", SM_T0, 600);
        sm_signal(
            &mut t,
            "crowdsec",
            Some("4"),
            "203.0.113.8",
            SM_T0 + SM_S,
            600,
        );
        assert_eq!(t.lists.rewrites, 0);
        sm_signal(
            &mut t,
            "crowdsec",
            Some("5"),
            "203.0.113.7",
            SM_T0 + 2 * SM_S,
            600,
        );
        assert_eq!(t.lists.rewrites, 1);
    }

    #[test]
    fn an_unnamed_reason_in_a_dropping_default_turns_a_shared_slot_to_drop() {
        let mut t = sm_moded(); // ids observes, the default drops
        sm_signal(&mut t, "ids", None, "203.0.113.7", SM_T0, 600);
        t.detect_from(
            sm_net("203.0.113.7"),
            "x",
            SM_T0 + SM_S,
            None,
            None,
            Some(Duration::from_secs(600)),
        );
        assert_eq!(sm_reasons(&t, "203.0.113.7"), vec![(false, DEFAULT_SOURCE)]);
        assert_eq!(sm_observing(&t, "203.0.113.7"), Some(false));
    }

    #[test]
    fn a_shared_slot_of_two_observing_sources_keeps_the_first() {
        let mut t = BlockTable::with_lists(SmModeLists::default(), SM_POLICY, SM_NODE);
        t.set_source_modes(
            &[
                ("ids".into(), SourceMode::Observe),
                ("ids2".into(), SourceMode::Observe),
            ],
            SourceMode::Drop,
        )
        .unwrap();
        sm_signal(&mut t, "ids", None, "203.0.113.7", SM_T0, 600);
        sm_signal(&mut t, "ids2", None, "203.0.113.7", SM_T0 + SM_S, 600);
        assert_eq!(
            sm_reasons(&t, "203.0.113.7"),
            vec![(false, 0)],
            "one anonymous slot"
        );
    }

    #[test]
    fn a_dropping_reason_pushed_into_the_anonymous_slot_keeps_it_dropping() {
        let mut t = sm_moded();
        let target = "203.0.113.7";
        sm_signal(&mut t, "crowdsec", Some("c"), target, SM_T0, 60); // ends first
        sm_signal(&mut t, "ids", None, target, SM_T0 + SM_S, 600); // the anonymous slot
        for i in 1..=MAX_SUPPORT_PER_TARGET - 2 {
            sm_signal(
                &mut t,
                "ids",
                Some(&i.to_string()),
                target,
                SM_T0 + SM_S,
                600,
            );
        }
        assert_eq!(sm_reasons(&t, target).len(), MAX_SUPPORT_PER_TARGET);
        assert_eq!(sm_observing(&t, target), Some(false));
        sm_signal(&mut t, "ids", Some("last"), target, SM_T0 + 2 * SM_S, 600);
        let list = sm_reasons(&t, target);
        assert_eq!(list.len(), MAX_SUPPORT_PER_TARGET);
        assert!(
            list.contains(&(false, 1)),
            "crowdsec's evicted reason holds in the anonymous slot: {list:?}"
        );
        assert_eq!(sm_observing(&t, target), Some(false));
    }

    #[test]
    fn an_observing_reason_pushed_into_an_observing_anonymous_slot_leaves_its_source() {
        let mut t = BlockTable::with_lists(SmModeLists::default(), SM_POLICY, SM_NODE);
        t.set_source_modes(
            &[
                ("ids".into(), SourceMode::Observe),
                ("ids2".into(), SourceMode::Observe),
            ],
            SourceMode::Drop,
        )
        .unwrap();
        let target = "203.0.113.7";
        sm_signal(&mut t, "ids2", Some("c"), target, SM_T0, 60); // ends first
        sm_signal(&mut t, "ids", None, target, SM_T0 + SM_S, 600); // the anonymous slot
        for i in 1..=MAX_SUPPORT_PER_TARGET - 1 {
            sm_signal(
                &mut t,
                "ids",
                Some(&i.to_string()),
                target,
                SM_T0 + SM_S,
                600,
            );
        }
        assert!(sm_reasons(&t, target).contains(&(false, 0)));
        assert!(!sm_reasons(&t, target).contains(&(false, 1)));
    }

    /// The room a new claim needs may be that of an ended one on its own target. What was noted for
    /// the new claim stays: one only an observing source holds is not offered to the mesh.
    #[test]
    fn room_made_on_the_same_target_does_not_offer_an_observed_claim() {
        let mut t = sm_moded();
        let target = "203.0.113.9";
        sm_signal(&mut t, "ids", Some("1"), target, SM_T0, 60);
        let first = t.claims.keys().next().unwrap().clone();
        let other = t.claims.values().next().unwrap().claim.clone();
        for i in 1..MAX_KNOWN_CLAIMS {
            let held = Held {
                claim: other.clone(),
                net: sm_net("203.0.113.10"),
                until_ms: None,
                end_local: None,
                allowed: true,
                in_quota: true,
                ended: false,
            };
            t.insert_held(format!("live-{i}"), held);
        }
        // A tick has seen its end; its turn to be forgotten has not come.
        let mut ended = t.forget_held(&first).unwrap();
        ended.bury();
        t.insert_held(first.clone(), ended);
        let now = SM_T0 + 61 * SM_S;
        sm_signal(&mut t, "ids", Some("2"), target, now, 60);
        assert_eq!((t.claims.len(), t.dead), (MAX_KNOWN_CLAIMS, 0));
        assert!(!t.claims.contains_key(&first));
        assert_eq!(sm_observing(&t, target), Some(true));
        assert!(!t.offers_own(sm_net(target), now));
    }

    #[test]
    fn this_nodes_claim_is_offered_only_while_a_dropping_source_holds_it() {
        let mut t = sm_moded();
        sm_signal(&mut t, "ids", Some("1"), "203.0.113.7", SM_T0, 600);
        assert!(!t.offers_own(sm_net("203.0.113.7"), SM_T0 + SM_S));
        sm_signal(
            &mut t,
            "crowdsec",
            Some("2"),
            "203.0.113.7",
            SM_T0 + SM_S,
            600,
        );
        assert!(t.offers_own(sm_net("203.0.113.7"), SM_T0 + 2 * SM_S));
        t.set_share_own(false);
        assert!(!t.offers_own(sm_net("203.0.113.7"), SM_T0 + 2 * SM_S));
    }

    #[test]
    fn an_unnamed_reason_on_a_full_target_joins_the_slot_its_eviction_made() {
        let mut t = sm_moded();
        let target = "203.0.113.7";
        for i in 1..=MAX_SUPPORT_PER_TARGET {
            sm_signal(
                &mut t,
                "crowdsec",
                Some(&i.to_string()),
                target,
                SM_T0,
                60 + i as u64,
            );
        }
        assert!(sm_reasons(&t, target).iter().all(|(id, _)| *id));
        sm_signal(&mut t, "ids", None, target, SM_T0 + SM_S, 600);
        let list = sm_reasons(&t, target);
        // Eviction makes room by turning the earliest-ending sm_reasons into the anonymous slot;
        // the new reason joins that slot instead of adding a second one.
        assert_eq!(list.len(), MAX_SUPPORT_PER_TARGET - 1, "{list:?}");
        assert_eq!(
            list.iter().filter(|(id, _)| !id).count(),
            1,
            "one anonymous slot"
        );
        assert_eq!(
            sm_observing(&t, target),
            Some(false),
            "it keeps the dropping source"
        );
    }

    // ADR-0037: the store's compiler switches a source at run time.

    #[test]
    fn a_source_switched_at_run_time_rewrites_its_applied_entries_at_once() {
        let mut t = sm_moded();
        sm_signal(&mut t, "ids", Some("1"), "203.0.113.7", SM_T0, 600);
        sm_signal(&mut t, "crowdsec", Some("2"), "203.0.113.8", SM_T0, 600);
        assert_eq!(sm_observing(&t, "203.0.113.7"), Some(true));
        let _ = t.take_persisted(SM_T0);
        assert!(!t.dirty());
        let changed = t
            .switch_source_modes(&[("ids".into(), SourceMode::Drop)], SM_T0 + SM_S)
            .unwrap();
        assert_eq!(changed, vec![("ids".to_string(), SourceMode::Drop)]);
        assert_eq!(
            sm_observing(&t, "203.0.113.7"),
            Some(false),
            "the entry drops now, not at the target's next change"
        );
        assert_eq!(
            t.acting_ips(),
            HashSet::from([sm_net("203.0.113.7"), sm_net("203.0.113.8")])
        );
        assert!(t.offers_own(sm_net("203.0.113.7"), SM_T0 + SM_S));
        assert!(t.dirty(), "the names table goes to the state file");
        let rewrites = t.lists.rewrites;
        let changed = t
            .switch_source_modes(&[("ids".into(), SourceMode::Observe)], SM_T0 + 2 * SM_S)
            .unwrap();
        assert_eq!(changed, vec![("ids".to_string(), SourceMode::Observe)]);
        assert_eq!(sm_observing(&t, "203.0.113.7"), Some(true));
        assert_eq!(
            sm_observing(&t, "203.0.113.8"),
            Some(false),
            "crowdsec kept its mode"
        );
        assert_eq!(
            t.lists.rewrites,
            rewrites + 1,
            "rewritten in place, its slot kept"
        );
        let _ = t.take_persisted(SM_T0 + 2 * SM_S);
        assert_eq!(
            t.switch_source_modes(&[("ids".into(), SourceMode::Observe)], SM_T0 + 3 * SM_S),
            Ok(vec![]),
            "the same modes change nothing"
        );
        assert!(!t.dirty(), "nor the state file");
    }

    /// Review of #96, F1: a switch that names MAX_SOURCE_NAMES new sources evicts an old one
    /// from the names table, and its reasons fall to the default source. Its live entries take
    /// the default mode now, and the evicted source is reported as changed.
    #[test]
    fn a_source_the_switch_evicts_from_the_names_table_takes_the_default_at_once() {
        let mut t = BlockTable::with_lists(SmModeLists::default(), SM_POLICY, SM_NODE);
        t.set_source_modes(&[("ids".into(), SourceMode::Drop)], SourceMode::Observe)
            .unwrap();
        sm_signal(&mut t, "ids", Some("1"), "203.0.113.7", SM_T0, 600);
        assert_eq!(sm_observing(&t, "203.0.113.7"), Some(false));
        let named: Vec<(String, SourceMode)> = (0..MAX_SOURCE_NAMES)
            .map(|i| (format!("n{i}"), SourceMode::Observe))
            .collect();
        assert_eq!(
            t.switch_source_modes(&named, SM_T0 + SM_S),
            Ok(vec![("ids".to_string(), SourceMode::Observe)]),
            "ids left the table: the default (observe) holds its reasons"
        );
        assert!(t.observes_target(sm_net("203.0.113.7"), SM_T0 + SM_S));
        assert_eq!(
            sm_observing(&t, "203.0.113.7"),
            Some(true),
            "the kernel entry observes now"
        );
    }

    #[test]
    fn a_source_the_switch_no_longer_names_takes_the_default_and_a_bad_switch_changes_nothing() {
        let mut t = sm_moded();
        sm_signal(&mut t, "ids", Some("1"), "203.0.113.7", SM_T0, 600);
        assert_eq!(
            t.switch_source_modes(&[], SM_T0 + SM_S),
            Ok(vec![("ids".to_string(), SourceMode::Drop)]),
            "ids is no longer named: the default (drop) holds it"
        );
        assert_eq!(sm_observing(&t, "203.0.113.7"), Some(false));
        let named: Vec<(String, SourceMode)> = (0..=MAX_SOURCE_NAMES)
            .map(|i| (format!("s{i}"), SourceMode::Observe))
            .collect();
        assert!(t.switch_source_modes(&named, SM_T0 + 2 * SM_S).is_err());
        let twice = [
            ("ids".to_string(), SourceMode::Observe),
            ("ids".to_string(), SourceMode::Drop),
        ];
        assert!(t.switch_source_modes(&twice, SM_T0 + 2 * SM_S).is_err());
        assert_eq!(
            sm_observing(&t, "203.0.113.7"),
            Some(false),
            "nothing changed"
        );
        let ids = t.source_index("ids");
        assert_eq!(t.mode_of(ids), SourceMode::Drop);
    }

    // ADR-0037's open limit: a claim already on the mesh when its source returns to observe.

    /// What a peer of this node holds, with every source in drop.
    fn sm_peer() -> BlockTable<SmModeLists> {
        BlockTable::with_lists(SmModeLists::default(), SM_POLICY, SM_NODE + 1)
    }

    /// One digest of `node` reaching `peer`, with the repair it asks for; false when none was.
    fn sm_repair(
        node: &BlockTable<SmModeLists>,
        peer: &mut BlockTable<SmModeLists>,
        now: u64,
    ) -> bool {
        if peer.digest_of(SM_NODE, now) == node.digest(now) {
            return false;
        }
        let (claims, retracted) = node.snapshot(now);
        for claim in claims {
            peer.adopt(claim, true, now);
        }
        peer.retract(SM_NODE, &retracted, now);
        true
    }

    const SM_HELD: &str = "203.0.113.7";

    #[test]
    fn a_source_returned_to_observe_takes_its_blocks_back_from_the_mesh() {
        let mut t = sm_moded();
        t.switch_source_modes(&[("ids".into(), SourceMode::Drop)], SM_T0)
            .unwrap();
        sm_signal(&mut t, "ids", Some("1"), SM_HELD, SM_T0, 600);
        sm_signal(&mut t, "crowdsec", Some("2"), "203.0.113.8", SM_T0, 600);
        let mut peer = sm_peer();
        assert!(sm_repair(&t, &mut peer, SM_T0));
        assert!(peer.is_blocked(sm_net(SM_HELD)));

        let now = SM_T0 + SM_S;
        t.switch_source_modes(&[("ids".into(), SourceMode::Observe)], now)
            .unwrap();
        assert!(
            !sm_repair(&t, &mut peer, now),
            "the views agree until the claim is taken back"
        );
        t.tick(now);
        let withdrawn = t.take_withdrawn();
        assert_eq!(withdrawn.len(), 1);
        assert!(t.take_withdrawn().is_empty());
        // Live, as the node broadcasts it: nothing is left to repair.
        let mut live = sm_peer();
        for claim in peer.claims.values().map(|h| h.claim.clone()) {
            live.adopt(claim, true, now);
        }
        live.retract(SM_NODE, &withdrawn, now);
        assert!(!sm_repair(&t, &mut live, now));
        // Missed, then found by digest: one repair, not one at every digest.
        assert!(sm_repair(&t, &mut peer, now));
        for p in [&live, &peer] {
            assert!(!p.is_blocked(sm_net(SM_HELD)), "the peer lets it go");
            assert!(p.is_blocked(sm_net("203.0.113.8")), "crowdsec's stays");
        }
        assert!(!sm_repair(&t, &mut peer, now + SM_S));

        assert_eq!(sm_observing(&t, SM_HELD), Some(true), "here it observes on");
        assert_eq!(
            t.own_standing(sm_net(SM_HELD), now),
            vec![(
                t.own_standing(sm_net(SM_HELD), now)[0].0.clone(),
                Some(SM_T0 + 600 * SM_S)
            )],
            "one claim, with the end it had"
        );
        assert!(
            t.retract_detection("ids", "1", sm_net(SM_HELD), now + SM_S)
                .label()
                == "lifted",
            "its source can still take it back"
        );
    }

    #[test]
    fn a_source_returned_to_drop_offers_its_block_again() {
        let mut t = sm_moded();
        let mut peer = sm_peer();
        for (i, mode) in [SourceMode::Drop, SourceMode::Observe, SourceMode::Drop]
            .into_iter()
            .enumerate()
        {
            let now = SM_T0 + i as u64 * SM_S;
            t.switch_source_modes(&[("ids".into(), mode)], now).unwrap();
            sm_signal(&mut t, "ids", Some("1"), SM_HELD, now, 600);
            t.tick(now);
            sm_repair(&t, &mut peer, now);
            assert_eq!(peer.is_blocked(sm_net(SM_HELD)), mode == SourceMode::Drop);
            assert!(!sm_repair(&t, &mut peer, now));
        }
    }

    #[test]
    fn a_block_whose_last_dropping_reason_ended_leaves_the_mesh() {
        let mut t = sm_moded();
        sm_signal(&mut t, "crowdsec", Some("1"), SM_HELD, SM_T0, 60);
        sm_signal(&mut t, "ids", Some("2"), SM_HELD, SM_T0, 600);
        let mut peer = sm_peer();
        sm_repair(&t, &mut peer, SM_T0);
        assert!(peer.is_blocked(sm_net(SM_HELD)));
        let end = SM_T0 + 60 * SM_S;
        assert!(t.offers_own(sm_net(SM_HELD), end - 1));
        assert!(!t.offers_own(sm_net(SM_HELD), end), "over at its end");
        let now = end + SM_S;
        t.tick(now);
        sm_repair(&t, &mut peer, now);
        assert!(!peer.is_blocked(sm_net(SM_HELD)));
        assert!(!sm_repair(&t, &mut peer, now));
        assert_eq!(sm_observing(&t, SM_HELD), Some(true));
    }

    /// A peer's block is no reason to vouch for the target: shared, this node's observing claim
    /// would count in a quorum and outlive the peer's on every other node.
    #[test]
    fn an_observing_claim_is_not_offered_because_a_peer_blocks_the_target() {
        let mut t = sm_moded();
        let mut other = sm_peer();
        sm_signal(&mut other, "crowdsec", Some("1"), SM_HELD, SM_T0, 60);
        t.adopt(other.snapshot(SM_T0).0.remove(0), true, SM_T0);
        sm_signal(&mut t, "ids", Some("2"), SM_HELD, SM_T0, 600);
        assert_eq!(sm_observing(&t, SM_HELD), Some(false), "the peer's acts");
        assert!(!t.offers_own(sm_net(SM_HELD), SM_T0));
        assert!(t.snapshot(SM_T0).0.is_empty());
    }

    /// With no reason kept the default mode decides, and an operator ban is no own claim that
    /// could be withheld: it never goes to the mesh at all.
    #[test]
    fn the_default_mode_decides_for_a_target_with_no_reason_and_a_ban_is_not_withheld() {
        let net = sm_net(SM_HELD);
        for (default, offers) in [(SourceMode::Drop, true), (SourceMode::Observe, false)] {
            let mut t = BlockTable::with_lists(SmModeLists::default(), SM_POLICY, SM_NODE);
            t.set_source_modes(&[("ids".into(), SourceMode::Observe)], default)
                .unwrap();
            assert_eq!(t.offers_own(net, SM_T0), offers);
            t.add_local(net, ClaimKind::Operator, "ban", SM_T0).unwrap();
            assert!(!t.withholds(net));
            t.add_local(net, ClaimKind::Detector, "local", SM_T0)
                .unwrap();
            assert_eq!(t.withholds(net), !offers);
            assert_eq!(t.snapshot(SM_T0).0.len(), usize::from(offers));
        }
    }

    #[test]
    fn a_restart_takes_back_only_what_a_peer_was_offered() {
        let restart = |t: &mut BlockTable<SmModeLists>, now: u64| {
            let saved = t.take_persisted(now);
            let mut back = sm_moded();
            back.restore(
                sm_parse_state(&serde_json::to_vec(&saved).unwrap()),
                |_| true,
                now,
            );
            back.tick(now);
            back
        };
        let mut t = sm_moded();
        sm_signal(&mut t, "ids", Some("1"), SM_HELD, SM_T0, 600);
        let mut back = restart(&mut t, SM_T0 + SM_S);
        assert!(back.take_withdrawn().is_empty(), "never offered");
        // Offered, then the node comes back with its source in observe.
        t.switch_source_modes(&[("ids".into(), SourceMode::Drop)], SM_T0 + SM_S)
            .unwrap();
        let mut back = restart(&mut t, SM_T0 + 2 * SM_S);
        assert_eq!(back.take_withdrawn().len(), 1);
        assert!(back.snapshot(SM_T0 + 2 * SM_S).0.is_empty());
        // Nor is a claim that follows one which ended before its turn came.
        back.withdrawing.insert(sm_net("203.0.113.8"));
        sm_signal(
            &mut back,
            "ids",
            Some("2"),
            "203.0.113.8",
            SM_T0 + 2 * SM_S,
            600,
        );
        back.tick(SM_T0 + 2 * SM_S);
        assert!(back.take_withdrawn().is_empty());
        let mut again = restart(&mut back, SM_T0 + 3 * SM_S);
        assert!(again.take_withdrawn().is_empty(), "taken back once");
    }

    #[test]
    fn a_suspended_claim_is_taken_back_and_stays_suspended() {
        let mut t = sm_moded();
        t.switch_source_modes(&[("ids".into(), SourceMode::Drop)], SM_T0)
            .unwrap();
        sm_signal(&mut t, "ids", Some("1"), SM_HELD, SM_T0, 600);
        t.recheck(|_| false, SM_T0);
        t.switch_source_modes(&[("ids".into(), SourceMode::Observe)], SM_T0 + SM_S)
            .unwrap();
        t.tick(SM_T0 + SM_S);
        assert_eq!(t.take_withdrawn().len(), 1, "peers still enforced it");
        assert_eq!(sm_observing(&t, SM_HELD), None);
        t.recheck(|_| true, SM_T0 + 2 * SM_S);
        assert_eq!(sm_observing(&t, SM_HELD), Some(true));
    }

    /// A mass switch is paced, and with the retraction records full the claims stay offered:
    /// the node never says it took back what no record holds.
    #[test]
    fn claims_are_taken_back_within_the_tick_budget_and_the_records_room() {
        let mut t = sm_moded();
        t.switch_source_modes(&[("ids".into(), SourceMode::Drop)], SM_T0)
            .unwrap();
        let total = MAX_TICK_SETTLES + 17;
        for i in 0..total {
            let target = format!("10.1.{}.{}", i / 256, i % 256);
            sm_signal(&mut t, "ids", Some(&i.to_string()), &target, SM_T0, 600);
        }
        for i in 0..MAX_KNOWN_CLAIMS {
            t.retractions
                .insert(format!("{i:064x}"), Retraction::default());
        }
        t.switch_source_modes(&[("ids".into(), SourceMode::Observe)], SM_T0)
            .unwrap();
        t.withdraw_offers(SM_T0);
        assert!(t.take_withdrawn().is_empty(), "no room for the records");
        assert_eq!(t.snapshot(SM_T0).0.len(), total);
        t.retractions.remove(&format!("{:064x}", 0));
        t.withdraw_offers(SM_T0);
        assert_eq!(t.take_withdrawn().len(), 1, "room for one record");
        t.retractions.clear();
        t.tick(SM_T0);
        assert_eq!(t.take_withdrawn().len(), MAX_TICK_SETTLES);
        assert_eq!(t.snapshot(SM_T0).0.len(), 16);
        t.tick(SM_T0);
        assert_eq!(t.take_withdrawn().len(), 16);
        assert!(t.snapshot(SM_T0).0.is_empty());
        assert_eq!(t.claims.len(), total, "each replaced by one");
    }
}
