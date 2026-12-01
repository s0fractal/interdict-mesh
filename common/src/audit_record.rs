//! The node's audit records: one list of their kinds and one reading of their fields.
//!
//! A record's payload is `TAG|Name:value|…`, written by the node into the hash chain of
//! [`crate::audit_log`]. The writers named each tag as a string literal and the two readers
//! (`replay.rs` and `interdict-mon`) split the text by hand, each its own way: a misspelt tag
//! was an unknown record that a reader passed over in silence, and `interdict-mon` read fields
//! out of the free-text reason (review 2026-11-30). Writers now name a [`Kind`]; readers parse
//! with [`Record`] and match on [`Kind`], so a kind added here is a compile error in a reader that
//! must decide what it means, and a tag that is no kind is [`Record::tag`] with no kind.
//!
//! The bytes do not change: every tag and layout is the one written before.

use core::fmt;

/// The address family a per-address kind is written with (`DYNAMIC_BLOCK_V4`).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Family {
    V4,
    V6,
}

impl Family {
    pub const fn suffix(self) -> &'static str {
        match self {
            Family::V4 => "_V4",
            Family::V6 => "_V6",
        }
    }
}

macro_rules! kinds {
    ($( $(#[$doc:meta])* $kind:ident = $tag:literal $(, $family:ident)? ;)*) => {
        /// Every kind of record the node writes at the top of its audit log.
        #[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
        pub enum Kind {
            $( $(#[$doc])* $kind, )*
        }

        impl Kind {
            /// Every kind, in this list's order.
            pub const ALL: &'static [Kind] = &[$(Kind::$kind),*];

            /// The tag, without a family suffix for the per-address kinds.
            pub const fn name(self) -> &'static str {
                match self {
                    $(Kind::$kind => $tag,)*
                }
            }

            /// Whether the tag carries the address family (`_V4`, `_V6`).
            pub const fn by_family(self) -> bool {
                match self {
                    $(Kind::$kind => kinds!(@family $($family)?),)*
                }
            }
        }
    };
    (@family family) => { true };
    (@family) => { false };
}

kinds! {
    /// The node's start: build, node id and TTL policy (ADR-0016).
    NodeStart = "NODE_START";
    /// The node's orderly stop, the last record before the audit flush.
    NodeShutdown = "NODE_SHUTDOWN";
    /// The operator accepted the loss of a state file that could not be restored.
    StateLossAccepted = "STATE_LOSS_ACCEPTED";
    /// A volumetric detector reports an attack on a victim (`ATTACK:` over IPC).
    AttackReported = "ATTACK_REPORTED";
    /// A volumetric detector reports the attack over.
    AttackCleared = "ATTACK_CLEARED";
    /// A peer's telemetry named an attacker (written `AUTO_BLOCK_IP: <address>`, without `|`).
    AutoBlockIp = "AUTO_BLOCK_IP";
    /// A detector's block this node decided and put in the kernel map.
    DynamicBlock = "DYNAMIC_BLOCK", family;
    /// A detector's block decided but not yet in the kernel map.
    BlockPending = "BLOCK_PENDING";
    /// A block request this node refused (protected target, capacity).
    BlockRefused = "BLOCK_REFUSED";
    /// A block lifted because its target became protected.
    BlockReleasedProtected = "BLOCK_RELEASED_PROTECTED";
    /// A block whose end came.
    BlockExpired = "BLOCK_EXPIRED", family;
    /// What a removed kernel entry did while it was in force (ADR-0014).
    BlockOutcome = "BLOCK_OUTCOME";
    /// A `--block` prefix of the command line.
    StaticBlock = "STATIC_BLOCK", family;
    /// An operator's block (control socket).
    OperatorBan = "OPERATOR_BAN", family;
    /// An operator's lift.
    OperatorUnban = "OPERATOR_UNBAN", family;
    /// An operator's flush of detector blocks.
    OperatorFlush = "OPERATOR_FLUSH";
    /// An operator's flush of every block.
    OperatorFlushAll = "OPERATOR_FLUSH_ALL";
    /// A detector took back one of its events (ADR-0019).
    DetectorRetract = "DETECTOR_RETRACT";
    /// A detector signal the node received.
    Signal = "SIGNAL";
    /// A detector signal the node refused.
    SignalRefused = "SIGNAL_REFUSED";
    /// A detector signal the node had already acted on.
    SignalDuplicate = "SIGNAL_DUPLICATE";
    /// A trap hit reported over IPC.
    TrapHit = "TRAP_HIT";
    /// A peer's claim this node enforces.
    MeshBlock = "MESH_BLOCK", family;
    /// A peer's claim this node holds without enforcing it.
    MeshBlockHeld = "MESH_BLOCK_HELD";
    /// A peer's claim this node refused.
    MeshBlockRefused = "MESH_BLOCK_REFUSED";
    /// A peer took back its claims on a target.
    MeshUnblock = "MESH_UNBLOCK";
    /// The peers file was reloaded.
    PeersReloaded = "PEERS_RELOADED";
    /// The protected set changed.
    ProtectedChanged = "PROTECTED_CHANGED";
    /// The node restored its own decisions from the state file.
    StateRestored = "STATE_RESTORED";
    /// The state file could not be restored.
    StateRestoreFailed = "STATE_RESTORE_FAILED";
    /// `--enforce` at start: drop or observe.
    EnforceMode = "ENFORCE_MODE";
    /// At start, one per configured source and one for the rest (`Source:*`): its mode
    /// (ADR-0035).
    SourceMode = "SOURCE_MODE";
    /// The storm latch moved (strict or normal parsing).
    DefenseMode = "DEFENSE_MODE";
    /// The mesh-wide storm latch engaged.
    ClusterStormEngaged = "CLUSTER_STORM_ENGAGED";
    /// The mesh-wide storm latch cleared.
    ClusterStormCleared = "CLUSTER_STORM_CLEARED";
    /// The kernel blocklist crossed a fill watermark.
    BlocklistWatermark = "BLOCKLIST_WATERMARK";
    /// A sampled drop event of the XDP program.
    KernelDropNotify = "KERNEL_DROP_NOTIFY";
    /// The wall clock stepped (ADR-0017).
    ClockStep = "CLOCK_STEP";
    /// A Flowspec discard rule announced upstream.
    FlowspecAnnounce = "FLOWSPEC_ANNOUNCE";
    /// A Flowspec discard rule withdrawn upstream.
    FlowspecWithdraw = "FLOWSPEC_WITHDRAW";
    /// Flowspec export was turned off.
    FlowspecDisabled = "FLOWSPEC_DISABLED";
    /// A peer's statement of its own audit head (ADR-0021).
    AuditWitness = "AUDIT_WITNESS";
    /// This node's audit head stamped by an external anchor.
    AuditAnchor = "AUDIT_ANCHOR";
    /// Records the writer lost (a gap in the log).
    AuditLost = "AUDIT_LOST";
    /// Records the writer's queue dropped (a gap in the log).
    AuditQueueOverflow = "AUDIT_QUEUE_OVERFLOW";
    /// Block outcomes the table dropped past its bound before they were written (a gap in the
    /// outcomes, not in the chain).
    OutcomesLost = "OUTCOMES_LOST";
    /// A line a local client asked the node to keep (`DB_LOG:`), framed as data.
    ClientLog = "CLIENT_LOG";
}

/// A record's tag: its kind and, for a per-address kind, its family.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Tag {
    pub kind: Kind,
    pub family: Option<Family>,
}

impl Kind {
    /// The tag of a kind that carries no family.
    pub const fn tag(self) -> Tag {
        Tag {
            kind: self,
            family: None,
        }
    }

    /// The tag of a per-address kind for an address of `family`.
    pub const fn of(self, family: Family) -> Tag {
        Tag {
            kind: self,
            family: Some(family),
        }
    }
}

impl Tag {
    /// The kind a tag names; `None` for a tag that is no kind, and for a per-address kind
    /// without its family (or a family on a kind without one).
    pub fn parse(tag: &str) -> Option<Tag> {
        for kind in Kind::ALL {
            let Some(rest) = tag.strip_prefix(kind.name()) else {
                continue;
            };
            let family = match rest {
                "" => None,
                "_V4" => Some(Family::V4),
                "_V6" => Some(Family::V6),
                _ => continue,
            };
            if family.is_some() == kind.by_family() {
                return Some(Tag {
                    kind: *kind,
                    family,
                });
            }
        }
        None
    }
}

impl fmt::Display for Tag {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.kind.name())?;
        match self.family {
            Some(family) => f.write_str(family.suffix()),
            None => Ok(()),
        }
    }
}

/// One record's payload, read once. Fields are `Name:value` between `|`; the free text of a
/// decision (`Reason:`, or an outcome's `Cause:`) is opaque and taken whole, so a reason that
/// contains `|IP:…` frames no field. The node appends its own context after a decision's
/// reason (`|Enforced|Claim:…`, `|Claim:…`, `|At:…`): source and event ids cannot contain `|`,
/// so the last such boundary is the node's.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Record<'a> {
    /// The tag as written (also one that is no kind).
    pub tag: &'a str,
    head: &'a str,
    text: Option<&'a str>,
    context: &'a str,
}

/// Where `needle` first starts in `hay`, at `from` or later.
fn find(hay: &[u8], needle: &[u8], from: usize) -> Option<usize> {
    let mut at = from;
    while at + needle.len() <= hay.len() {
        if hay.get(at..at + needle.len()) == Some(needle) {
            return Some(at);
        }
        at += 1;
    }
    None
}

/// Where `needle` last starts in `hay`, at `from` or later.
fn rfind(hay: &[u8], needle: &[u8], from: usize) -> Option<usize> {
    let mut at = hay.len().checked_sub(needle.len())?;
    while at >= from {
        if hay.get(at..at + needle.len()) == Some(needle) {
            return Some(at);
        }
        at = at.checked_sub(1)?;
    }
    None
}

/// A payload's parts by offset: the head (tag and fields) up to `head_end`, the free text from
/// `text.0` to `text.1` (after the first free-text marker, up to the last context boundary in
/// it), and the node's context from `context` to the end. In that order, never overlapping, so
/// no field is read from the free text. Kani: `audit_record::proofs::the_parts_follow_each_other`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct Parts {
    head_end: usize,
    text: Option<(usize, usize)>,
    context: usize,
}

fn parts(payload: &[u8], free: &[u8], boundary: Option<&[u8]>) -> Parts {
    let len = payload.len();
    let Some(at) = find(payload, free, 0) else {
        return Parts {
            head_end: len,
            text: None,
            context: len,
        };
    };
    let start = at + free.len();
    let end = boundary
        .and_then(|b| rfind(payload, b, start))
        .unwrap_or(len);
    Parts {
        head_end: at,
        text: Some((start, end)),
        context: end,
    }
}

/// A refusal of a protected target, whose free text has no node context after it: its third
/// `|` part (after the tag and the address) is `Protected:…`.
fn protected_refusal(tag: &str, head: &str) -> bool {
    tag == Kind::BlockRefused.name()
        && head
            .split('|')
            .nth(2)
            .is_some_and(|field| field.starts_with("Protected:"))
}

impl<'a> Record<'a> {
    pub fn parse(payload: &'a str) -> Record<'a> {
        // `AUTO_BLOCK_IP: <address>` is the one record written with no `|` after its tag.
        let tag = payload
            .split('|')
            .next()
            .unwrap_or_default()
            .split(": ")
            .next()
            .unwrap_or_default();
        let free = if tag == Kind::BlockOutcome.name() {
            "|Cause:"
        } else {
            "|Reason:"
        };
        let bytes = payload.as_bytes();
        let head_end = find(bytes, free.as_bytes(), 0).unwrap_or(bytes.len());
        let head = payload.get(..head_end).unwrap_or_default();
        let boundary = match Tag::parse(tag).map(|t| t.kind) {
            Some(Kind::DynamicBlock) => Some("|Enforced|Claim:"),
            Some(Kind::BlockPending) => Some("|Claim:"),
            Some(Kind::BlockRefused) if !protected_refusal(tag, head) => Some("|At:"),
            _ => None,
        };
        let split = parts(bytes, free.as_bytes(), boundary.map(str::as_bytes));
        let text = split.text.and_then(|(start, end)| payload.get(start..end));
        // From the `|` that opens the node's context: its empty first part is no field.
        let context = payload.get(split.context..).unwrap_or_default();
        Record {
            tag,
            head: head.get(tag.len()..).unwrap_or_default(),
            text,
            context,
        }
    }

    /// The kind, if the tag names one.
    pub fn kind(&self) -> Option<Tag> {
        Tag::parse(self.tag)
    }

    /// Whether this is a refusal of a protected target (`BLOCK_REFUSED|IP:…|Protected:…`).
    pub fn is_protected_refusal(&self) -> bool {
        // `head` starts at the `|` after the tag: its parts are "", IP, the third field.
        protected_refusal(self.tag, self.head)
    }

    /// The free text: a decision's `Reason`, an outcome's `Cause`.
    pub fn text(&self) -> Option<&'a str> {
        self.text
    }

    /// Every `Name:value` field outside the free text, in order: those before it, then the
    /// node's context after it. A part without `:` (`Enforced`) is no field.
    pub fn fields(&self) -> impl Iterator<Item = (&'a str, &'a str)> + 'a {
        self.head
            .split('|')
            .chain(self.context.split('|'))
            .filter_map(|p| p.split_once(':'))
    }

    /// The last field of that name outside the free text (as a map built from [`Self::fields`]).
    pub fn field(&self, name: &str) -> Option<&'a str> {
        self.fields()
            .filter(|(n, _)| *n == name)
            .map(|(_, v)| v)
            .last()
    }
}

#[cfg(kani)]
mod proofs {
    use super::*;

    /// Payloads up to this many bytes: a free-text marker, a context boundary and bytes around
    /// both fit, so every branch of `parts` is reached; longer payloads take no other path.
    const LEN: usize = 12;

    /// On any bytes and for each context boundary, `parts` returns head, free text and context
    /// in order and within the payload: no field is read from inside the free text.
    #[kani::proof]
    #[kani::unwind(14)]
    fn the_parts_follow_each_other() {
        let bytes: [u8; LEN] = kani::any();
        let len: usize = kani::any();
        kani::assume(len <= LEN);
        let which: u8 = kani::any();
        // Three-byte markers stand for the node's: `parts` takes them as given.
        let boundary: Option<&[u8]> = if which % 2 == 0 { None } else { Some(b"|A:") };
        let p = parts(&bytes[..len], b"|R:", boundary);
        assert!(p.head_end <= len && p.context <= len);
        match p.text {
            None => assert!(p.head_end == len && p.context == len),
            Some((start, end)) => {
                assert!(p.head_end + 3 == start && start <= end);
                assert!(end <= p.context);
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    extern crate std;
    use std::string::ToString;
    use std::vec::Vec;

    #[test]
    fn every_kind_is_read_back_from_its_tag() {
        for kind in Kind::ALL {
            let tags: Vec<Tag> = if kind.by_family() {
                [kind.of(Family::V4), kind.of(Family::V6)].to_vec()
            } else {
                [kind.tag()].to_vec()
            };
            for tag in tags {
                assert_eq!(Tag::parse(&tag.to_string()), Some(tag), "{tag}");
            }
        }
    }

    #[test]
    fn a_tag_that_is_no_kind_is_not_read_as_one() {
        for tag in [
            "",
            "DYNAMIC_BLOCK",
            "DYNAMIC_BLOCK_V5",
            "NODE_START_V4",
            "DYNAMIC_BLOK_V4",
            "MESH_BLOCK_HELD_V4",
            "node_start",
        ] {
            assert_eq!(Tag::parse(tag), None, "{tag}");
        }
        assert_eq!(
            Tag::parse("MESH_BLOCK_HELD"),
            Some(Kind::MeshBlockHeld.tag()),
            "a longer kind is not a family of a shorter one"
        );
        assert_eq!(
            Tag::parse("OPERATOR_FLUSH_ALL"),
            Some(Kind::OperatorFlushAll.tag())
        );
    }

    #[test]
    fn tags_are_distinct() {
        let names: Vec<&str> = Kind::ALL.iter().map(|k| k.name()).collect();
        for (i, a) in names.iter().enumerate() {
            assert!(!names[i + 1..].contains(a), "{a} twice");
        }
    }

    #[test]
    fn a_reason_frames_no_field_and_the_nodes_context_after_it_is_read() {
        let r = Record::parse(
            "DYNAMIC_BLOCK_V4|IP:192.0.2.1|TTL:60s|Reason:suricata: x|IP:6.6.6.6|Enforced|Claim:ab|At:5|Event:s/1",
        );
        assert_eq!(r.kind(), Some(Kind::DynamicBlock.of(Family::V4)));
        assert_eq!(r.field("IP"), Some("192.0.2.1"));
        assert_eq!(r.text(), Some("suricata: x|IP:6.6.6.6"));
        assert_eq!(r.field("Claim"), Some("ab"));
        assert_eq!(r.field("At"), Some("5"));
        assert_eq!(r.field("Event"), Some("s/1"));
        assert_eq!(r.field("Enforced"), None);
    }

    #[test]
    fn the_last_boundary_is_the_nodes() {
        let r = Record::parse("BLOCK_PENDING|IP:192.0.2.1|Reason:a|Claim:fake|Claim:real|At:7");
        assert_eq!(r.text(), Some("a|Claim:fake"));
        assert_eq!(r.field("Claim"), Some("real"));
        let r = Record::parse("BLOCK_REFUSED|IP:192.0.2.1|TTL:1s|Reason:b|At:1|At:2");
        assert_eq!(r.text(), Some("b|At:1"));
        assert_eq!(r.field("At"), Some("2"));
    }

    #[test]
    fn a_protected_refusal_keeps_its_whole_reason() {
        let r = Record::parse("BLOCK_REFUSED|IP:192.0.2.1|Protected:host|Reason:x|At:1");
        assert!(r.is_protected_refusal());
        assert_eq!(r.text(), Some("x|At:1"));
        assert_eq!(r.field("At"), None);
        assert!(!Record::parse("BLOCK_REFUSED|IP:192.0.2.1|TTL:1s|Reason:x").is_protected_refusal());
        assert!(!Record::parse("BLOCK_PENDING|IP:1|Protected:host").is_protected_refusal());
    }

    #[test]
    fn an_outcomes_cause_is_its_free_text() {
        let r = Record::parse(
            "BLOCK_OUTCOME|IP:192.0.2.1|Dropped:3|Seconds:9|Cause:peer 2: x|Dropped:0",
        );
        assert_eq!(r.kind(), Some(Kind::BlockOutcome.tag()));
        assert_eq!(r.field("Dropped"), Some("3"));
        assert_eq!(r.field("Seconds"), Some("9"));
        assert_eq!(r.text(), Some("peer 2: x|Dropped:0"));
    }

    #[test]
    fn a_record_without_free_text_has_only_fields() {
        let r = Record::parse("OPERATOR_FLUSH|Released:2|At:9");
        assert_eq!(r.kind(), Some(Kind::OperatorFlush.tag()));
        assert_eq!(r.text(), None);
        assert_eq!(r.field("Released"), Some("2"));
        assert_eq!(r.fields().count(), 2);
        assert_eq!(
            Record::parse("AUTO_BLOCK_IP: 2001:db8::1").kind(),
            Some(Kind::AutoBlockIp.tag())
        );
        assert_eq!(Record::parse("UNKNOWN_THING|A:1").kind(), None);
        assert_eq!(Record::parse("UNKNOWN_THING|A:1").tag, "UNKNOWN_THING");
    }
}
