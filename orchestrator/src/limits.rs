//! Bounds of the detector adapters past which a detection, or the attacker's connection that
//! would lead to one, is lost or refused, and of `monitor`'s reading of the audit log, from which
//! a source's shadow verdict and so its right to drop is made (G3). They stand here and not in
//! each binary so the numeric contracts (docs/numeric-contracts.json) name the very constants
//! the binaries run with.
use std::time::Duration;

/// Decisions the CrowdSec adapter keeps while the node cannot be reached.
pub const CROWDSEC_OUTBOX: usize = 100_000;

/// Alerts the Suricata adapter keeps while the node cannot be reached.
pub const SURICATA_OUTBOX: usize = 10_000;
/// Maximum distinct source addresses retained by the Suricata adapter's cooldown policy.
pub const SURICATA_COOLDOWNS: usize = 100_000;
/// The longest EVE record the Suricata adapter reads, LF included; a longer one is skipped.
pub const EVE_LINE_BYTES: usize = 1024 * 1024;

/// Lines waiting for the trap's delivery thread.
pub const TRAP_SUBMIT_QUEUE: usize = 1024;
/// Signals of the trap the node has not answered yet.
pub const TRAP_OUTBOX: usize = 1024;
/// Connections the trap serves at once, over all its ports.
pub const TRAP_CONNECTIONS: usize = 256;
/// No trap session holds one of those slots longer than this. A client trickling a byte per
/// read (each read waits up to 8 s), or one that never reads a tarpit's writes, held its slot
/// indefinitely, and the ban came only when the session ended.
pub const TRAP_SESSION: Duration = Duration::from_secs(300);

/// Flushes `monitor` remembers for the shadow gate; the oldest go first.
pub const MAX_FLUSHES: usize = 4096;
/// Ends, and corrections, `monitor` remembers per target before their outcomes.
pub const MAX_ENDS: usize = 16;
/// How long the gate keeps a correction: an outcome is written within a tick or two of its
/// block's removal, so a correction older than this covers no outcome still to come.
pub const CORRECTION_HORIZON_MS: u64 = 3_600_000;
/// A flush names no targets. An outcome is taken for a flush's only when it follows it within
/// this window and no record names another end; anything later is `other`, not a guess.
pub const FLUSH_WINDOW_MS: u64 = 3000;
